#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "esp_eth.h"
#include "esp_eth_mac_w5500.h"
#include "esp_eth_phy_w5500.h"
#include "driver/spi_master.h"
#include "esp_http_server.h"
#include "esp_timer.h"
#include "driver/gpio.h"

static const char *TAG = "eth-lldp-tool";

// ────────────────────────────────────────────────
// Locally administered MAC address for W5500
// (W5500 has no built-in MAC; an explicit valid
//  unicast address is required or managed switches
//  such as Cisco Catalyst will reject the device.)
// First byte 0x02 = locally administered + unicast.
// Change the remaining bytes to suit your deployment
// if running multiple devices on the same network.
// ────────────────────────────────────────────────
#define W5500_MAC_ADDR { 0x02, 0xAB, 0xCD, 0xEF, 0x01, 0x02 }

// ────────────────────────────────────────────────
// Pin assignments
// ────────────────────────────────────────────────
#define W5500_MOSI_GPIO  11
#define W5500_MISO_GPIO  12
#define W5500_SCLK_GPIO  13
#define W5500_CS_GPIO    14
#define W5500_INT_GPIO   10
#define W5500_RST_GPIO    9

// ────────────────────────────────────────────────
// Global LLDP storage
// ────────────────────────────────────────────────
typedef struct {
    char chassis_id[128];
    char system_name[128];
    char port_desc[128];
    char mgmt_addr[64];
    bool valid;
} lldp_data_t;

static lldp_data_t latest_lldp = {0};
static esp_netif_ip_info_t eth_ip_info;
static bool eth_got_ip = false;

// ────────────────────────────────────────────────
// Simple LLDP parser
// ────────────────────────────────────────────────
static void parse_lldp(const uint8_t *payload, uint32_t payload_len) {
    if (payload_len < 4) return;

    uint32_t offset = 0;
    while (offset + 2 < payload_len) {
        uint8_t tlv_header = payload[offset];
        uint8_t type = (tlv_header >> 3) & 0x7F;
        uint16_t len  = ((tlv_header & 0x01) << 8) | payload[offset + 1];
        const uint8_t *value = payload + offset + 2;

        if (len == 0 || offset + 2 + len > payload_len) break;

        switch (type) {
            case 1: // Chassis ID
                if (len > 1) {
                    snprintf(latest_lldp.chassis_id, sizeof(latest_lldp.chassis_id),
                             "%.*s", len - 1, value + 1);
                }
                break;
            case 4: // System Name
                snprintf(latest_lldp.system_name, sizeof(latest_lldp.system_name),
                         "%.*s", (int)len, value);
                break;
            case 5: // Port Description
                snprintf(latest_lldp.port_desc, sizeof(latest_lldp.port_desc),
                         "%.*s", (int)len, value);
                break;
            case 8: // Management Address
                if (len >= 6 && value[0] == 1 && value[1] == 4) {
                    snprintf(latest_lldp.mgmt_addr, sizeof(latest_lldp.mgmt_addr),
                             "%u.%u.%u.%u", value[2], value[3], value[4], value[5]);
                }
                break;
            default:
                break;
        }
        offset += 2 + len;
    }
    latest_lldp.valid = true;
    ESP_LOGI(TAG, "LLDP frame parsed — chassis='%s' sysname='%s'",
             latest_lldp.chassis_id, latest_lldp.system_name);
}

// ────────────────────────────────────────────────
// Custom RX handler — intercepts LLDP frames
//
// LLDP multicast (01:80:C2:00:00:0E, ethertype 0x88CC)
// is parsed and consumed here WITHOUT promiscuous mode;
// the W5500 hardware MAC filter passes that specific
// multicast address by default.
//
// All other frames are forwarded to the IP stack via
// esp_netif_receive(), which is the correct public API
// in ESP-IDF v6.0.  The esp_netif handle is passed in
// via the priv pointer set in app_main().
// ────────────────────────────────────────────────
static esp_err_t lldp_input_handler(esp_eth_handle_t eth_hdl, uint8_t *buffer,
                                     uint32_t length, void *priv) {
    if (length >= 14) {
        uint16_t ethertype = (buffer[12] << 8) | buffer[13];

        if (ethertype == 0x88CC &&
            memcmp(buffer, "\x01\x80\xc2\x00\x00\x0e", 6) == 0) {
            parse_lldp(buffer + 14, length - 14);
            free(buffer); // Must free when not forwarding
            return ESP_OK;
        }
    }

    // Forward all non-LLDP frames to the IP stack
    if (priv != NULL) {
        return esp_netif_receive((esp_netif_t *)priv, buffer, length, NULL);
    }

    free(buffer); // Safety: drop if no netif registered
    return ESP_OK;
}

// ────────────────────────────────────────────────
// HTTP root handler (web page)
// ────────────────────────────────────────────────
static esp_err_t root_get_handler(httpd_req_t *req) {
    char resp[1536];
    char ip_str[16] = "—";

    if (eth_got_ip) esp_ip4addr_ntoa(&eth_ip_info.ip, ip_str, sizeof(ip_str));

    snprintf(resp, sizeof(resp),
        "<!DOCTYPE html><html><head>"
        "<meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>ESP32 Network Tool</title>"
        "<style>body{font-family:Arial;margin:20px;} h1{color:#333;} table{border-collapse:collapse;width:100%%;}"
        "th,td{border:1px solid #ddd;padding:8px;text-align:left;} th{background:#f2f2f2;}</style>"
        "</head><body>"
        "<h1>ESP32-S3 + W5500 Network Info</h1>"
        "<h2>Ethernet Status</h2>"
        "<p>IP Address: %s</p>"
        "<h2>Latest LLDP Info (from connected switch)</h2>"
        "<table>"
        "<tr><th>Field</th><th>Value</th></tr>"
        "<tr><td>Chassis ID</td><td>%s</td></tr>"
        "<tr><td>System Name</td><td>%s</td></tr>"
        "<tr><td>Port Description</td><td>%s</td></tr>"
        "<tr><td>Management IP</td><td>%s</td></tr>"
        "</table>"
        "<p><small>Page auto-refreshes every 10 s | Uptime: %u s</small></p>"
        "<script>setTimeout(()=>location.reload(),10000);</script>"
        "</body></html>",
        ip_str,
        latest_lldp.valid ? latest_lldp.chassis_id : "—",
        latest_lldp.valid ? latest_lldp.system_name : "—",
        latest_lldp.valid ? latest_lldp.port_desc   : "—",
        latest_lldp.valid ? latest_lldp.mgmt_addr   : "—",
        (unsigned int)(esp_timer_get_time() / 1000000ULL)
    );

    httpd_resp_set_type(req, "text/html");
    httpd_resp_send(req, resp, HTTPD_RESP_USE_STRLEN);
    return ESP_OK;
}

// ────────────────────────────────────────────────
// Start HTTP server
// ────────────────────────────────────────────────
static httpd_handle_t start_webserver(void) {
    httpd_handle_t server = NULL;
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.lru_purge_enable = true;

    if (httpd_start(&server, &config) == ESP_OK) {
        httpd_uri_t root = {
            .uri     = "/",
            .method  = HTTP_GET,
            .handler = root_get_handler,
            .user_ctx = NULL
        };
        httpd_register_uri_handler(server, &root);
    }
    return server;
}

// ────────────────────────────────────────────────
// Wi-Fi SoftAP initialization
// ────────────────────────────────────────────────
static void wifi_init_softap(void) {
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);

    wifi_config_t wifi_config = {
        .ap = {
            .ssid           = "ESP32-LLDP-Tool",
            .ssid_len       = strlen("ESP32-LLDP-Tool"),
            .channel        = 1,
            .password       = "networktool",
            .max_connection = 4,
            .authmode       = WIFI_AUTH_WPA2_PSK
        },
    };

    esp_wifi_set_mode(WIFI_MODE_AP);
    esp_wifi_set_config(WIFI_IF_AP, &wifi_config);
    esp_wifi_start();

    ESP_LOGI(TAG, "WiFi SoftAP started. SSID: ESP32-LLDP-Tool  Pass: networktool");
}

// ────────────────────────────────────────────────
// Ethernet event handlers
// ────────────────────────────────────────────────
static void eth_event_handler(void *arg, esp_event_base_t event_base,
                              int32_t event_id, void *event_data) {
    if (event_base == ETH_EVENT) {
        switch (event_id) {
            case ETHERNET_EVENT_CONNECTED:
                ESP_LOGI(TAG, "Ethernet Link Up");
                break;
            case ETHERNET_EVENT_DISCONNECTED:
                ESP_LOGI(TAG, "Ethernet Link Down");
                eth_got_ip = false;
                break;
            case ETHERNET_EVENT_START:
                ESP_LOGI(TAG, "Ethernet Started");
                break;
            default:
                break;
        }
    }
}

static void got_ip_event_handler(void *arg, esp_event_base_t event_base,
                                 int32_t event_id, void *event_data) {
    ip_event_got_ip_t *event = (ip_event_got_ip_t *) event_data;
    ESP_LOGI(TAG, "Ethernet Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
    eth_ip_info = event->ip_info;
    eth_got_ip = true;
}

// ────────────────────────────────────────────────
// Main application entry point
// ────────────────────────────────────────────────
void app_main(void) {
    esp_err_t ret;

    // ── NVS ─────────────────────────────────────
    ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    // ── Netif + event loop (once only) ──────────
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    // ── Wi-Fi AP + HTTP server ───────────────────
    wifi_init_softap();
    start_webserver();

    // ── GPIO ISR service (required for W5500 INT) ─
    ESP_ERROR_CHECK(gpio_install_isr_service(0));
    ESP_LOGI(TAG, "GPIO ISR service installed");

    // ── SPI bus ─────────────────────────────────
    spi_bus_config_t buscfg = {
        .mosi_io_num     = W5500_MOSI_GPIO,
        .miso_io_num     = W5500_MISO_GPIO,
        .sclk_io_num     = W5500_SCLK_GPIO,
        .quadwp_io_num   = -1,
        .quadhd_io_num   = -1,
        .max_transfer_sz = 4096,
    };
    ESP_ERROR_CHECK(spi_bus_initialize(SPI2_HOST, &buscfg, SPI_DMA_CH_AUTO));
    ESP_LOGI(TAG, "SPI bus initialized (host %d, DMA enabled)", SPI2_HOST);

    // ── Hardware reset W5500 ─────────────────────
    gpio_config_t io_conf = {
        .pin_bit_mask = (1ULL << W5500_RST_GPIO),
        .mode         = GPIO_MODE_OUTPUT,
        .pull_up_en   = 0,
        .pull_down_en = 0,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    gpio_config(&io_conf);

    ESP_LOGI(TAG, "Resetting W5500 (GPIO %d)...", W5500_RST_GPIO);
    gpio_set_level(W5500_RST_GPIO, 0);
    vTaskDelay(pdMS_TO_TICKS(100));
    gpio_set_level(W5500_RST_GPIO, 1);
    vTaskDelay(pdMS_TO_TICKS(300));

    // ── SPI device ──────────────────────────────
    // FIX: Clock reduced from 5 MHz → 2 MHz for reliable
    // operation on longer traces / noisier boards.
    // Once stable you may increase incrementally (4, 8, 20 MHz).
    // FIX: SPI_DEVICE_HALFDUPLEX removed — W5500 requires
    // full-duplex SPI; half-duplex prevented correct RX.
    spi_device_interface_config_t devcfg = {
        .command_bits   = 0,
        .address_bits   = 0,
        .dummy_bits     = 0,
        .mode           = 0,
        .clock_speed_hz = 2 * 1000 * 1000,  // 2 MHz — conservative starting point
        .spics_io_num   = W5500_CS_GPIO,
        .flags          = 0,                 // Full-duplex (default)
        .queue_size     = 4,
    };

    eth_w5500_config_t w5500_cfg = ETH_W5500_DEFAULT_CONFIG(SPI2_HOST, &devcfg);
    w5500_cfg.int_gpio_num = W5500_INT_GPIO;

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&w5500_cfg, &mac_cfg);
    if (mac == NULL) {
        ESP_LOGE(TAG, "Failed to create W5500 MAC instance");
        return;
    }

    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.phy_addr = 1;
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_cfg);
    if (phy == NULL) {
        ESP_LOGE(TAG, "Failed to create W5500 PHY instance");
        return;
    }

    esp_eth_config_t eth_config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_eth_handle_t eth_handle = NULL;
    ESP_ERROR_CHECK(esp_eth_driver_install(&eth_config, &eth_handle));

    // ── FIX: Set explicit MAC address ───────────
    // W5500 has no built-in MAC. Without a valid unicast
    // address, managed switches (e.g. Cisco Catalyst) will
    // reject the device, causing link flap and DHCP failure.
    // 0x02 = locally administered + unicast.
    uint8_t mac_addr[6] = W5500_MAC_ADDR;
    ESP_ERROR_CHECK(esp_eth_ioctl(eth_handle, ETH_CMD_S_MAC_ADDR, mac_addr));
    ESP_LOGI(TAG, "MAC address set to %02X:%02X:%02X:%02X:%02X:%02X",
             mac_addr[0], mac_addr[1], mac_addr[2],
             mac_addr[3], mac_addr[4], mac_addr[5]);

    // ── Attach netif ─────────────────────────────
    esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
    esp_netif_t *eth_netif = esp_netif_new(&netif_cfg);
    esp_eth_netif_glue_handle_t glue = esp_eth_new_netif_glue(eth_handle);
    ESP_ERROR_CHECK(esp_netif_attach(eth_netif, glue));

    // ── Event handlers ───────────────────────────
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT,  ESP_EVENT_ANY_ID,    &eth_event_handler,    NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT,   IP_EVENT_ETH_GOT_IP, &got_ip_event_handler, NULL));

    // ── LLDP input interceptor ───────────────────
    // eth_netif is passed as priv so the handler can forward
    // non-LLDP frames via esp_netif_receive() (public v6.0 API).
    // Promiscuous mode is intentionally NOT enabled:
    //   • it is unnecessary for LLDP (the W5500 hardware MAC
    //     filter already passes the 01:80:C2:00:00:0E multicast)
    //   • enabling it on a Cisco Catalyst can trigger port-security
    //     or spanning-tree events that cause link flap.
    ESP_ERROR_CHECK(esp_eth_update_input_path(eth_handle, lldp_input_handler, eth_netif));
    ESP_LOGI(TAG, "LLDP input interceptor installed (promiscuous mode OFF)");

    // ── Start Ethernet ───────────────────────────
    ESP_ERROR_CHECK(esp_eth_start(eth_handle));

    ESP_LOGI(TAG, "Ethernet started");
    ESP_LOGI(TAG, "Pins — MOSI:%d  MISO:%d  SCLK:%d  CS:%d  INT:%d  RST:%d",
             W5500_MOSI_GPIO, W5500_MISO_GPIO, W5500_SCLK_GPIO,
             W5500_CS_GPIO, W5500_INT_GPIO, W5500_RST_GPIO);
    ESP_LOGI(TAG, "Connect Ethernet → browse to the DHCP-assigned IP, or");
    ESP_LOGI(TAG, "connect to Wi-Fi SSID 'ESP32-LLDP-Tool' and open http://192.168.4.1");
}