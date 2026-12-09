# Draft Post LinkedIn — Passive IoT Security Audit (CozyLife LN882HKI)

Lanjutan dari postingan sebelumnya (https://lnkd.in/p/gd5EYyA8): saya melakukan passive security audit pada trafik jaringan smart plug Wi-Fi (CozyLife / DoHome, SoC Lightning LN882HKI, firmware 1.0.2).

Melalui capture pasif di MikroTik (bridge-local) dan analisis Wireshark pada dua sesi terpisah, ditemukan 9 kelemahan keamanan & konfigurasi:

Temuan Utama (High / Medium):
1. Cleartext Secret Key di 100% Trafik Cloud (CWE-319 & CWE-522)
   • Total frame TLS: 0.
   • REST API (POST http://api-us.doiting.com/api/v2/device/status, port 80) dan broker cloud (50.116.19.128:8899) berjalan tanpa TLS.
   • 14/14 paket keluar ke broker mengulang device_key statis 32-karakter secara terbuka (disensor blur di screenshot), bersama status saklar & data daya.

2. Saluran Cek OTA Tanpa HTTPS (CWE-494)
   • Respons HTTP port 80 mengembalikan metadata OTA (firmware_version & download_url) tanpa enkripsi, berisiko bila bootloader tidak memverifikasi tanda tangan digital firmware secara ketat.

3. Kontrol Cloud & Lokal Tanpa Proteksi Memadai (CWE-306, CWE-345, CWE-400)
   • Perintah kontrol dari broker cloud (TCP:8899) tanpa TLS maupun HMAC.
   • Di LAN, port TCP:5555 menerima kontrol relay ON/OFF & pembacaan daya tanpa autentikasi, dengan batas slot socket TCP lwIP.

Temuan Tambahan (Low / Hardening):
• Bypass DNS Lokal: perangkat query langsung ke 1.1.1.1:53 meski DHCP memberi DNS lokal.
• Kurang Acak & Deterministik (CWE-200 & CWE-330): device_id/topik diturunkan dari MAC fisik; IP ID (0x0002 -> 0x0007) & source port lwIP naik sekuensial (49153 -> 49803).
• CORS permisif (Access-Control-Allow-Origin: *) pada API status (CWE-942).

Threat Model & Batas Validasi:
• Celah LAN (TCP:5555) tervalidasi langsung di jaringan lokal (tidak terekspos internet di balik NAT).
• Temuan cloud (HTTP:80 & TCP:8899) adalah observasi pasif yang mensyaratkan posisi on-path/MitM — tidak dilakukan uji eksploitasi aktif ke server pihak ketiga.

Mitigasi (Blue Team):
• Static DHCP Lease + rule MikroTik drop semua WAN keluar (filter MAC + out-interface=ether1) — menahan >18.200 paket call-home sambil tetap mengontrol 100% lokal via TCP:5555.
• Isolasi ke VLAN IoT / whitelist akses port 5555.

Dokumentasi, tabel CWE, screenshot, dan kontroler Python zero-dependency di GitHub:
https://github.com/shitodcy/cozylife-ln882hki-local-freedom

Seluruh analisis dilakukan secara pasif pada perangkat & lab pribadi untuk edukasi keamanan IoT.

#IoTSecurity #CyberSecurity #VulnerabilityAssessment #Wireshark #NetworkSecurity #MikroTik #BlueTeam #ReverseEngineering #Linux #Python
