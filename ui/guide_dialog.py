"""Trilingual (EN/TR/ES), searchable in-app Glossary & Guide dialog for WhyCrash."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QScrollArea,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from ui.styles import get_palette

_UI_STRINGS: dict[str, dict[str, str]] = {
    "title": {
        "en": "Guide — What Is What?",
        "tr": "Rehber — Ne Nedir?",
        "es": "Guía — ¿Qué es cada cosa?",
    },
    "subtitle": {
        "en": "Plain-language explanations of Windows diagnostics, hardware metrics & WhyCrash features.",
        "tr": "Windows teşhis terimleri, donanım metrikleri ve WhyCrash özelliklerinin sade açıklamaları.",
        "es": "Explicaciones sencillas de diagnósticos de Windows, métricas de hardware y funciones de WhyCrash.",
    },
    "search_ph": {
        "en": "Search topics (e.g. TPM, WHEA, XMP, MPO, 141…)",
        "tr": "Konu ara (örn. TPM, WHEA, XMP, MPO, 141…)",
        "es": "Buscar temas (p. ej. TPM, WHEA, XMP, MPO, 141…)",
    },
    "all_cats": {"en": "All Topics", "tr": "Tüm Konular", "es": "Todos los Temas"},
    "lbl_what": {"en": "What is it?", "tr": "Nedir?", "es": "¿Qué es?"},
    "lbl_why": {"en": "Why does it matter?", "tr": "Neden önemli?", "es": "¿Por qué importa?"},
    "lbl_action": {"en": "What should you do?", "tr": "Ne yapmalısın?", "es": "¿Qué deberías hacer?"},
    "count": {"en": "{n} topic(s)", "tr": "{n} konu", "es": "{n} tema(s)"},
    "no_match": {
        "en": "No matching topics found. Try another keyword.",
        "tr": "Eşleşen konu bulunamadı. Başka bir anahtar kelime deneyin.",
        "es": "No se encontraron temas coincidentes. Prueba otra palabra clave.",
    },
    "close": {"en": "Close", "tr": "Kapat", "es": "Cerrar"},
}

_CATEGORIES: list[tuple[str, dict[str, str]]] = [
    ("all", {"en": "All Topics", "tr": "Tüm Konular", "es": "Todos los Temas"}),
    ("security", {"en": "Security & Boot", "tr": "Güvenlik ve Açılış", "es": "Seguridad y Arranque"}),
    ("crashes", {"en": "Crashes & BSOD", "tr": "Çökmeler ve BSOD", "es": "Fallos y BSOD"}),
    ("hardware", {"en": "Hardware & Storage", "tr": "Donanım ve Depolama", "es": "Hardware y Almacenamiento"}),
    ("latency", {"en": "Performance & Latency", "tr": "Performans ve Gecikme", "es": "Rendimiento y Latencia"}),
    ("network", {"en": "Network & Power", "tr": "Ağ ve Güç", "es": "Red y Energía"}),
    ("features", {"en": "WhyCrash Features", "tr": "WhyCrash Özellikleri", "es": "Funciones de WhyCrash"}),
]

# 20 comprehensive trilingual topics covering every required concept
_GUIDE_TOPICS: list[dict[str, Any]] = [
    {
        "id": "tpm",
        "cat": "security",
        "tags": "tpm 2.0 ftpm ptt bitlocker security",
        "title": {"en": "TPM 2.0", "tr": "TPM 2.0", "es": "TPM 2.0"},
        "what": {
            "en": "A dedicated security chip (or CPU firmware module like fTPM/PTT) that stores encryption keys and verifies boot integrity.",
            "tr": "Şifreleme anahtarlarını saklayan ve açılış bütünlüğünü doğrulayan özel bir güvenlik modülüdür (fTPM/PTT).",
            "es": "Un chip o módulo de firmware (fTPM/PTT) que guarda claves de cifrado y verifica la integridad del arranque.",
        },
        "why": {
            "en": "Required by Windows 11, BitLocker, Windows Hello, and modern OS security baselines.",
            "tr": "Windows 11, BitLocker, Windows Hello ve modern sistem güvenliği için gereklidir.",
            "es": "Requerido por Windows 11, BitLocker, Windows Hello y la seguridad moderna del sistema.",
        },
        "action": {
            "en": "If disabled, enable AMD fTPM or Intel PTT in your BIOS/UEFI security menu.",
            "tr": "Kapalıysa BIOS/UEFI güvenlik menüsünden AMD fTPM veya Intel PTT ayarını açın.",
            "es": "Si está desactivado, habilita AMD fTPM o Intel PTT en el menú de seguridad del BIOS/UEFI.",
        },
    },
    {
        "id": "secure_boot",
        "cat": "security",
        "tags": "uefi secure boot legacy gpt csm",
        "title": {"en": "UEFI Secure Boot", "tr": "UEFI Secure Boot", "es": "Arranque Seguro UEFI"},
        "what": {
            "en": "A UEFI firmware check that ensures only digitally signed bootloaders and OS kernels can start your PC.",
            "tr": "Bilgisayar açılırken yalnızca dijital imzalı önyükleyici ve işletim sistemi çekirdeğinin çalışmasına izin veren UEFI kontrolüdür.",
            "es": "Una verificación UEFI que garantiza que solo arranquen cargadores y núcleos firmados digitalmente.",
        },
        "why": {
            "en": "Blocks low-level bootkits and rootkits before Windows even loads.",
            "tr": "Windows yüklenmeden önce devreye giren bootkit ve rootkit tehditlerini engeller.",
            "es": "Bloquea bootkits y rootkits de bajo nivel antes de que cargue Windows.",
        },
        "action": {
            "en": "Ensure your system disk uses GPT (not MBR), disable CSM/Legacy Boot, and set Secure Boot to Enabled in BIOS.",
            "tr": "Sistem diskinizin GPT olduğundan emin olun, BIOS'ta CSM/Legacy kapatıp Secure Boot'u açın.",
            "es": "Asegúrate de usar disco GPT, desactiva CSM/Legacy y activa Secure Boot en el BIOS.",
        },
    },
    {
        "id": "vbs",
        "cat": "security",
        "tags": "vbs virtualization security hypervisor",
        "title": {
            "en": "VBS (Virtualization-Based Security)",
            "tr": "VBS (Sanallaştırma Tabanlı Güvenlik)",
            "es": "VBS (Seguridad Basada en Virtualización)",
        },
        "what": {
            "en": "Uses hardware virtualization to create an isolated secure memory region inside Windows.",
            "tr": "Donanım sanallaştırmasını kullanarak Windows içinde yalıtılmış güvenli bir bellek alanı oluşturur.",
            "es": "Usa virtualización de hardware para crear una región aislada de memoria segura en Windows.",
        },
        "why": {
            "en": "Protects credentials and kernel memory from exploits; foundation for Memory Integrity (HVCI).",
            "tr": "Kimlik bilgilerini ve çekirdek belleğini saldırılara karşı korur; Bellek Bütünlüğü'nün (HVCI) temelidir.",
            "es": "Protege credenciales y memoria del kernel; es la base de Integridad de Memoria (HVCI).",
        },
        "action": {
            "en": "Enable SVM (AMD) or VT-x (Intel) in BIOS if you want VBS enabled. Some legacy drivers may conflict.",
            "tr": "VBS kullanmak için BIOS'ta SVM (AMD) veya VT-x (Intel) açın. Bazı eski sürücüler çakışabilir.",
            "es": "Activa SVM (AMD) o VT-x (Intel) en el BIOS si deseas usar VBS. Algunos controladores antiguos pueden chocar.",
        },
    },
    {
        "id": "hvci",
        "cat": "security",
        "tags": "hvci core isolation memory integrity",
        "title": {
            "en": "HVCI (Memory Integrity)",
            "tr": "HVCI (Bellek Bütünlüğü / Çekirdek Yalıtımı)",
            "es": "HVCI (Integridad de Memoria)",
        },
        "what": {
            "en": "Also called Core Isolation / Memory Integrity; verifies that kernel-mode code and drivers are safe before executing.",
            "tr": "Çekirdek Yalıtımı olarak da bilinir; çekirdek modundaki sürücü ve kodların çalışmadan önce güvenli olduğunu doğrular.",
            "es": "También llamada Aislamiento del Núcleo; valida el código en modo kernel antes de ejecutarlo.",
        },
        "why": {
            "en": "Prevents malicious or tampered drivers from injecting unsigned code into the Windows kernel.",
            "tr": "Zararlı veya bozulmuş sürücülerin Windows çekirdeğine imzasız kod enjekte etmesini önler.",
            "es": "Evita que controladores maliciosos inyecten código sin firmar en el kernel de Windows.",
        },
        "action": {
            "en": "Toggle in Windows Security → Device Security → Core Isolation. Remove incompatible old .sys drivers if blocked.",
            "tr": "Windows Güvenliği → Cihaz Güvenliği → Çekirdek Yalıtımı üzerinden yönetin. Engelleyen eski .sys sürücülerini güncelleyin.",
            "es": "Gestiona en Seguridad de Windows → Seguridad del dispositivo → Aislamiento del núcleo.",
        },
    },
    {
        "id": "iommu",
        "cat": "security",
        "tags": "iommu vt-d amd-vi dma dmar ivrs",
        "title": {
            "en": "IOMMU (VT-d / AMD-Vi)",
            "tr": "IOMMU (VT-d / AMD-Vi)",
            "es": "IOMMU (VT-d / AMD-Vi)",
        },
        "what": {
            "en": "Hardware memory protection that restricts which memory addresses PCIe/Thunderbolt devices can access via DMA.",
            "tr": "PCIe ve Thunderbolt aygıtlarının DMA ile hangi bellek alanlarına erişebileceğini sınırlayan donanım korumasıdır.",
            "es": "Protección de memoria por hardware que limita el acceso DMA de dispositivos PCIe/Thunderbolt.",
        },
        "why": {
            "en": "Blocks rogue DMA hardware attacks and strengthens Kernel DMA Protection.",
            "tr": "Yetkisiz DMA donanım saldırılarını engeller ve Çekirdek DMA Koruması'nı güçlendirir.",
            "es": "Bloquea ataques DMA por hardware y refuerza la protección DMA del kernel.",
        },
        "action": {
            "en": "Enable Intel VT-d or AMD IOMMU in BIOS/UEFI when available.",
            "tr": "Mümkünse BIOS/UEFI ayarlarından Intel VT-d veya AMD IOMMU'yu etkinleştirin.",
            "es": "Activa Intel VT-d o AMD IOMMU en el BIOS/UEFI si está disponible.",
        },
    },
    {
        "id": "test_signing",
        "cat": "security",
        "tags": "test signing bcdedit unsigned driver watermark",
        "title": {
            "en": "Test Signing Mode",
            "tr": "Test İmzalama Modu (Test Signing)",
            "es": "Modo de Firma de Prueba (Test Signing)",
        },
        "what": {
            "en": "A Windows developer boot flag allowing unsigned or self-signed kernel drivers to load.",
            "tr": "İmzasız veya kendinden imzalı çekirdek sürücülerinin yüklenmesine izin veren Windows geliştirici modudur.",
            "es": "Una opción de arranque de Windows para desarrolladores que permite cargar controladores sin firmar.",
        },
        "why": {
            "en": "Leaves a major security gap and causes many strict security tools or games to refuse to start.",
            "tr": "Ciddi güvenlik açığı bırakır ve pek çok güvenlik aracı ile oyunun açılmamasına yol açar.",
            "es": "Deja un riesgo de seguridad y bloquea herramientas estrictas o juegos.",
        },
        "action": {
            "en": "Unless you actively develop drivers, turn it off as Admin: bcdedit /set testsigning off (then reboot).",
            "tr": "Sürücü geliştirmiyorsanız Yönetici olarak kapatın: bcdedit /set testsigning off (sonra yeniden başlatın).",
            "es": "Si no desarrollas controladores, desactívalo como Admin: bcdedit /set testsigning off y reinicia.",
        },
    },
    {
        "id": "bsod_lkr",
        "cat": "crashes",
        "tags": "bsod minidump livekernelreports 141 117 116 tdr",
        "title": {
            "en": "BSOD & LiveKernelReports (141/117)",
            "tr": "BSOD ve LiveKernelReports (141/117)",
            "es": "BSOD y LiveKernelReports (141/117)",
        },
        "what": {
            "en": "BSODs crash the whole OS and save a Minidump; LiveKernelReports (codes 0x141/0x117) capture GPU/driver hangs that Windows recovered without a full blue screen.",
            "tr": "BSOD tüm sistemi durdurup Minidump kaydeder; LiveKernelReports (0x141/0x117) ise mavi ekran olmadan Windows'un kurtardığı GPU/sürücü kilitlenmelerini tutar.",
            "es": "Un BSOD detiene todo Windows (Minidump); LiveKernelReports (0x141/0x117) registra bloqueos de GPU recuperados sin pantalla azul.",
        },
        "why": {
            "en": "0x141/0x117 black-screen flashes often precede full GPU crashes or indicate unstable overclocks/drivers.",
            "tr": "0x141/0x117 siyah ekran donmaları genellikle tam GPU çökmesinin habercisidir veya dengesiz sürücü/OC gösterir.",
            "es": "Los códigos 0x141/0x117 suelen anticipar fallos graves de GPU, overclock inestable o problemas de controlador.",
        },
        "action": {
            "en": "Inspect the suspected .sys module in the BSOD tab, clean-reinstall GPU drivers (DDU if repeating), and test stock GPU clocks.",
            "tr": "BSOD sekmesinde şüpheli .sys dosyasını inceleyin, GPU sürücüsünü temiz kurun ve hız aşırtmayı (OC) kapatıp deneyin.",
            "es": "Revisa el módulo .sys en la pestaña BSOD, reinstala el controlador gráfico limpio y prueba frecuencias de fábrica.",
        },
    },
    {
        "id": "kp41",
        "cat": "crashes",
        "tags": "kernel-power 41 unexpected shutdown psu reboot",
        "title": {
            "en": "Kernel-Power 41",
            "tr": "Kernel-Power 41",
            "es": "Kernel-Power 41",
        },
        "what": {
            "en": "A symptom event logged after Windows boots following an unclean shutdown (not always a PSU failure!).",
            "tr": "Windows düzgün kapanmadan yeniden başladığında yazılan bir sonuç kaydıdır (her zaman PSU arızası değildir!).",
            "es": "Un evento de síntoma tras un apagado inesperado (¡no siempre significa fuente defectuosa!).",
        },
        "why": {
            "en": "BugcheckCode != 0 means a hidden BSOD occurred; BugcheckCode == 0 often means power loss, thermal shutoff, or holding the power button.",
            "tr": "BugcheckCode sıfırdan farklıysa gizli BSOD vardır; sıfırsa güç kesintisi, aşırı ısınma veya düğmeden kapatma olasılığı yüksektir.",
            "es": "BugcheckCode != 0 indica un BSOD oculto; 0 suele indicar corte eléctrico, sobrecalentamiento o botón pulsado.",
        },
        "action": {
            "en": "Open WhyCrash precision details on the event to inspect BugcheckCode and SleepInProgress before blaming the PSU.",
            "tr": "PSU'yu suçlamadan önce olayın WhyCrash hassas teşhisinde BugcheckCode ve SleepInProgress değerlerine bakın.",
            "es": "Abre el detalle preciso de WhyCrash para revisar BugcheckCode y SleepInProgress antes de culpar a la fuente.",
        },
    },
    {
        "id": "whea",
        "cat": "crashes",
        "tags": "whea-logger 18 19 17 47 cpu pcie apicid mca",
        "title": {
            "en": "WHEA-Logger",
            "tr": "WHEA-Logger (Donanım Hatası)",
            "es": "WHEA-Logger (Error de Hardware)",
        },
        "what": {
            "en": "Windows Hardware Error Architecture reports genuine CPU, cache, RAM, or PCIe bus errors detected by hardware.",
            "tr": "Windows Donanım Hata Mimarisi; işlemci, önbellek, RAM veya PCIe veriyolundaki gerçek donanım hatalarını kaydeder.",
            "es": "Arquitectura de errores de hardware de Windows que informa fallos reales de CPU, caché, RAM o PCIe.",
        },
        "why": {
            "en": "Repeated WHEA 18/19/17 errors usually point to unstable CPU undervolt/PBO/Curve Optimizer, bad RAM XMP, or failing PCIe riser/NVMe.",
            "tr": "Tekrarlayan WHEA 18/19/17 kayıtları genellikle dengesiz undervolt/PBO, kararsız XMP veya PCIe/NVMe sorununa işaret eder.",
            "es": "Errores WHEA 18/19/17 repetidos suelen deberse a undervolt/PBO inestable, XMP o cable riser/NVMe.",
        },
        "action": {
            "en": "Note the ApicId / MCA Bank or PCIe device in WhyCrash, revert undervolt/OC to stock, and update BIOS.",
            "tr": "WhyCrash'teki ApicId / MCA Bank veya PCIe bilgisini not edin, OC/undervolt sıfırlayın ve BIOS güncelleyin.",
            "es": "Anota ApicId / MCA Bank o PCIe en WhyCrash, vuelve a valores de stock y actualiza el BIOS.",
        },
    },
    {
        "id": "smart_tbw",
        "cat": "hardware",
        "tags": "smart tbw nvme sata ssd wear hours temperature",
        "title": {
            "en": "SMART & TBW",
            "tr": "SMART ve TBW (Disk Sağlığı)",
            "es": "SMART y TBW (Salud del Disco)",
        },
        "what": {
            "en": "SMART tracks internal drive health (wear %, temperature, spare blocks, errors). TBW is Total Bytes Written over the SSD's lifetime.",
            "tr": "SMART, diskin iç sağlığını (yıpranma %, sıcaklık, yedek blok, hatalar) izler. TBW ise SSD'ye toplam yazılan veri miktarıdır.",
            "es": "SMART mide la salud interna del disco (desgaste %, temperatura, errores). TBW son los terabytes totales escritos.",
        },
        "why": {
            "en": "High wear, bad sectors, or unsafe shutdowns warn you before sudden data loss.",
            "tr": "Yüksek yıpranma, bozuk sektörler veya güvensiz kapanmalar ani veri kaybından önce uyarı verir.",
            "es": "Un desgaste alto o sectores defectuosos avisan antes de perder datos.",
        },
        "action": {
            "en": "Back up immediately if Health drops below 70% or Warning/Unhealthy appears; keep NVMe temps under 70 °C.",
            "tr": "Sağlık %70 altına düşerse veya Uyarı görünürse hemen yedek alın; NVMe sıcaklığını 70 °C altında tutun.",
            "es": "Haz copia de seguridad si la salud baja del 70% o aparece aviso; mantén el NVMe bajo 70 °C.",
        },
    },
    {
        "id": "ram_xmp",
        "cat": "hardware",
        "tags": "ram xmp expo jedec dual channel mhz ddr4 ddr5",
        "title": {
            "en": "RAM XMP/EXPO & Dual-Channel",
            "tr": "RAM XMP/EXPO ve Çift Kanal",
            "es": "RAM XMP/EXPO y Doble Canal",
        },
        "what": {
            "en": "XMP (Intel) and EXPO (AMD) run RAM at advertised speeds instead of slow JEDEC defaults. Dual-Channel uses two matched sticks for 2× memory bandwidth.",
            "tr": "XMP/EXPO belleği yavaş JEDEC hızı yerine kutudaki hızında çalıştırır. Çift Kanal ise iki modülle 2× bant genişliği sağlar.",
            "es": "XMP/EXPO ejecuta la RAM a su velocidad anunciada frente a JEDEC. Doble Canal duplica el ancho de banda con dos módulos.",
        },
        "why": {
            "en": "Running Single-Channel or JEDEC can cost noticeable gaming FPS; conversely, an unstable XMP profile causes random BSODs (0x1A/0x4E/0x50).",
            "tr": "Tek kanal veya JEDEC oyunlarda FPS kaybettirebilir; ancak kararsız XMP profili rastgele BSOD (0x1A/0x4E/0x50) üretebilir.",
            "es": "Canal simple o JEDEC reduce FPS; un XMP inestable provoca pantallazos azules aleatorios (0x1A/0x4E/0x50).",
        },
        "action": {
            "en": "Use slots A2+B2 for dual-channel. If crashes occur with XMP on, test temporarily at JEDEC defaults or run Windows Memory Diagnostic.",
            "tr": "Çift kanal için A2+B2 slotlarını kullanın. Çökme varsa XMP'yi geçici olarak kapatıp bellek testi yapın.",
            "es": "Usa las ranuras A2+B2 para doble canal. Si hay fallos con XMP, prueba con JEDEC o ejecuta diagnóstico de memoria.",
        },
    },
    {
        "id": "dpc_timer",
        "cat": "latency",
        "tags": "dpc isr interrupt latency timer resolution audio crackle stutter",
        "title": {
            "en": "DPC / Interrupt Latency & Timer Resolution",
            "tr": "DPC / Kesme Gecikmesi ve Zamanlayıcı Çözünürlüğü",
            "es": "Latencia DPC / Interrupciones y Resolución de Temporizador",
        },
        "what": {
            "en": "DPC/ISR latency measures how long drivers hold up the CPU. Timer Resolution controls how finely Windows schedules thread wakeups (15.6 ms default vs ~0.5–1.0 ms).",
            "tr": "DPC/ISR gecikmesi sürücülerin işlemciyi ne kadar meşgul ettiğini ölçer. Zamanlayıcı Çözünürlüğü Windows'un zamanlama hassasiyetidir (15.6 ms yerine ~0.5–1.0 ms).",
            "es": "La latencia DPC/ISR mide cuánto retrasan los controladores a la CPU. La resolución del temporizador ajusta la precisión de planificación.",
        },
        "why": {
            "en": "Latency spikes from Wi-Fi, GPU, or RGB drivers cause micro-stutters and audio crackling even with high FPS.",
            "tr": "Wi-Fi, GPU veya RGB sürücülerindeki gecikme sıçramaları yüksek FPS'te bile takılma ve ses cızırtısı yaratır.",
            "es": "Picos de latencia en controladores Wi-Fi, GPU o RGB generan microcortes y chasquidos de audio.",
        },
        "action": {
            "en": "Update offending drivers, disable unused power-saving adapters, and avoid stacking conflicting timer-tweaking utilities.",
            "tr": "Sorunlu sürücüleri güncelleyin ve birbiriyle çakışan zamanlayıcı/optimizasyon araçlarını aynı anda çalıştırmayın.",
            "es": "Actualiza los controladores problemáticos y evita usar varias utilidades de temporizador a la vez.",
        },
    },
    {
        "id": "mpo_tdr",
        "cat": "latency",
        "tags": "mpo multi-plane overlay gpu tdr flicker black screen 0x141 0x117",
        "title": {
            "en": "MPO & GPU TDR",
            "tr": "MPO ve GPU TDR",
            "es": "MPO y GPU TDR",
        },
        "what": {
            "en": "MPO (Multi-Plane Overlay) lets Windows composite browser/game windows on separate GPU hardware planes. TDR resets a hung GPU driver after ~2 seconds.",
            "tr": "MPO, tarayıcı ve oyun pencerelerini ayrı donanım katmanlarında işler. TDR ise kilitlenen GPU sürücüsünü ~2 saniye sonra sıfırlar.",
            "es": "MPO compone ventanas en planos separados de la GPU. TDR reinicia un controlador gráfico bloqueado tras ~2 segundos.",
        },
        "why": {
            "en": "MPO bugs sometimes trigger flickering or black screens on multi-monitor/VRR setups; repeated TDRs indicate driver timeouts.",
            "tr": "MPO hataları çoklu monitör/VRR kurulumlarında titreme veya siyah ekrana yol açabilir; sık TDR sürücü zaman aşımı demektir.",
            "es": "Fallos de MPO causan parpadeos con varios monitores o VRR; los TDR repetidos indican bloqueos de controlador.",
        },
        "action": {
            "en": "Update GPU drivers and Windows first. Only toggle MPO off as a diagnostic workaround if flickering persists.",
            "tr": "Önce GPU sürücüsünü ve Windows'u güncelleyin. Titreme sürerse geçici teşhis olarak MPO'yu kapatıp test edin.",
            "es": "Actualiza controladores GPU y Windows primero. Desactiva MPO solo como prueba si persiste el parpadeo.",
        },
    },
    {
        "id": "sleep_power",
        "cat": "network",
        "tags": "modern standby s0 s3 sleep battery drain power plan",
        "title": {
            "en": "Modern Standby (S0 vs S3) & Power Plan",
            "tr": "Modern Bekleme (S0 / S3) ve Güç Planı",
            "es": "Espera Moderna (S0 vs S3) y Plan de Energía",
        },
        "what": {
            "en": "S3 is classic sleep (CPU off, RAM powered). Modern Standby (S0 Low Power Idle) acts like a phone so background tasks can keep running.",
            "tr": "S3 klasik uykudur (CPU kapalı, RAM açık). Modern Bekleme (S0) telefon gibi davranır; arka plan görevleri çalışıp pil tüketebilir.",
            "es": "S3 es suspensión clásica. Espera Moderna (S0) mantiene tareas en segundo plano como un móvil y puede gastar batería.",
        },
        "why": {
            "en": "S0 causes hot-laptop-in-bag drain and sleep crashes; overly aggressive Power Saver plans throttle CPU boost and USB hubs.",
            "tr": "S0 çantada ısınma/pil bitmesi ve uyku çökmelerine yol açabilir; aşırı tasarruf planları CPU hızını ve USB portlarını kısabilir.",
            "es": "S0 provoca drenaje de batería y fallos al suspender; un plan de ahorro excesivo frena CPU y puertos USB.",
        },
        "action": {
            "en": "Use Balanced/High Performance on AC power, check Wake Timers, and use Hibernate instead of Sleep for backpacks.",
            "tr": "Prizde Dengeli/Yüksek Performans kullanın, uyandırma zamanlayıcılarını kontrol edin ve çantada taşımak için Hazırda Beklet kullanın.",
            "es": "Usa Equilibrado/Alto rendimiento conectado, revisa temporizadores y usa Hibernar al transportar el portátil.",
        },
    },
    {
        "id": "dual_ping",
        "cat": "network",
        "tags": "ping gateway router isp packet loss jitter wifi ethernet",
        "title": {
            "en": "Dual-Line Ping (Gateway vs ISP)",
            "tr": "Çift Hatlı Ping (Modem vs ISS)",
            "es": "Ping Doble (Router vs ISP)",
        },
        "what": {
            "en": "Simultaneously pings your local router (Gateway) and an external internet server (ISP/WAN).",
            "tr": "Yerel modeminizi (Gateway) ve dış internet sunucusunu (ISS/WAN) aynı anda ölçer.",
            "es": "Mide al mismo tiempo la latencia hacia tu router local y hacia un servidor externo (ISP).",
        },
        "why": {
            "en": "Pinpoints lag instantly: Gateway spikes = Wi-Fi/cable/router issue. Flat Gateway + ISP spikes = provider or routing problem.",
            "tr": "Sorunu anında ayırır: Modemde sıçrama varsa Wi-Fi/kablo/router; modem düzgün ama dış hatta sıçrama varsa ISS kaynaklıdır.",
            "es": "Separa la causa al instante: picos en router = Wi-Fi/cable; router estable con picos externos = problema del ISP.",
        },
        "action": {
            "en": "Switch to Ethernet if Gateway jitter is high; contact your ISP with timestamps if only external hops spike.",
            "tr": "Modem gecikmesi dalgalıysa kablo (Ethernet) deneyin; yalnızca dış hat sıçrıyorsa ISS ile iletişime geçin.",
            "es": "Usa cable Ethernet si el router oscila; contacta a tu ISP si solo falla la salida externa.",
        },
    },
    {
        "id": "blackbox",
        "cat": "features",
        "tags": "black box crash module detective snapshot forensik",
        "title": {
            "en": "Black Box & Crash Module Detective",
            "tr": "Kara Kutu ve Çökme Modülü Dedektifi",
            "es": "Caja Negra y Detective de Módulos",
        },
        "what": {
            "en": "Captures pre-crash context (active apps, drivers, recent events) and maps faulting .sys/.dll modules back to their real vendor and package.",
            "tr": "Çökme öncesi bağlamı (etkin uygulamalar, sürücüler, olaylar) kaydeder ve hatalı .sys/.dll modüllerini gerçek üreticisiyle eşleştirir.",
            "es": "Captura el contexto previo al fallo y asocia módulos .sys/.dll con su fabricante y paquete real.",
        },
        "why": {
            "en": "Turns cryptic filenames like nvlddmkm.sys or rtwlane601.sys into clear root-cause clues.",
            "tr": "nvlddmkm.sys veya rtwlane601.sys gibi karmaşık dosya adlarını net nedenlere dönüştürür.",
            "es": "Convierte nombres técnicos como nvlddmkm.sys o rtwlane601.sys en pistas claras.",
        },
        "action": {
            "en": "Check the suspected module's publisher and update or uninstall the matching driver suite — never delete random .sys files.",
            "tr": "Şüpheli modülün üreticisini kontrol edip ilgili sürücü paketini güncelleyin; rastgele .sys dosyası silmeyin.",
            "es": "Actualiza o reinstala el paquete del fabricante; nunca borres archivos .sys manualmente.",
        },
    },
    {
        "id": "timeline",
        "cat": "features",
        "tags": "timeline causality history 7d 30d correlation",
        "title": {
            "en": "Unified Crash Timeline",
            "tr": "Birleşik Çökme Zaman Çizelgesi",
            "es": "Línea de Tiempo Unificada",
        },
        "what": {
            "en": "Plots system changes (Windows Updates, driver dates) above incidents (BSOD, LKR, WHEA, WER, network resets) on one chronological axis.",
            "tr": "Sistem değişikliklerini (güncellemeler, sürücü tarihleri) üst şeritte, olayları (BSOD, LKR, WHEA, WER, ağ) alt şeritte tek çizelgede gösterir.",
            "es": "Muestra cambios del sistema arriba e incidentes (BSOD, LKR, WHEA, WER, red) abajo en una sola línea temporal.",
        },
        "why": {
            "en": "Highlights causality patterns when crashes start within 48 hours after an update or driver install.",
            "tr": "Bir güncelleme veya sürücü kurulumundan sonraki 48 saat içinde başlayan çökme zincirlerini öne çıkarır.",
            "es": "Resalta posibles causas cuando los fallos empiezan en las 48 horas posteriores a un cambio.",
        },
        "action": {
            "en": "Toggle between 7d and 30d, hover any dot for details, and click it to jump straight to the matching tab.",
            "tr": "7g/30g arasında geçiş yapın, ayrıntı için noktaların üzerine gelin ve ilgili sekmeye gitmek için tıklayın.",
            "es": "Alterna entre 7d y 30d, pasa el cursor sobre los puntos y haz clic para abrir su pestaña.",
        },
    },
    {
        "id": "certificate",
        "cat": "features",
        "tags": "health certificate ekspertiz png pdf anonymize share",
        "title": {
            "en": "PC Health Certificate",
            "tr": "PC Sağlık Sertifikası (Ekspertiz Kartı)",
            "es": "Certificado de Salud del PC",
        },
        "what": {
            "en": "Generates a single-page shareable PNG or PDF summary card with health score, hardware, SMART disk life, security posture, and crash counts.",
            "tr": "Sağlık skoru, donanım, SMART disk ömrü, sistem güvenliği ve çökme sayaçlarını tek sayfalık PNG veya PDF kart olarak üretir.",
            "es": "Genera una tarjeta PNG o PDF de una página con puntuación, hardware, SMART, seguridad y fallos.",
        },
        "why": {
            "en": "Perfect for sharing diagnostics on forums, support tickets, or second-hand PC inspections without exposing personal data.",
            "tr": "Forumlarda, teknik destekte veya ikinci el PC alışverişinde kişisel veri sızdırmadan paylaşmak için idealdir.",
            "es": "Ideal para compartir en foros, soporte técnico o compraventa de PC sin exponer datos personales.",
        },
        "action": {
            "en": "Keep Anonymize enabled before sharing publicly — it strips hostnames, usernames, and disk serial numbers.",
            "tr": "Herkese açık paylaşmadan önce Anonimleştirme seçeneğini açık tutun; PC adı, kullanıcı ve seri numaraları gizlenir.",
            "es": "Mantén activada la anonimización antes de compartir para ocultar nombre de equipo, usuario y series.",
        },
    },
    {
        "id": "kernel_audit",
        "cat": "features",
        "tags": "kernel ring 0 drivers signature byovd loldrivers",
        "title": {
            "en": "Kernel (Ring 0) Audit",
            "tr": "Çekirdek (Ring 0) Denetimi",
            "es": "Auditoría de Kernel (Ring 0)",
        },
        "what": {
            "en": "Read-only scanner inspecting active .sys kernel drivers, digital signatures, cross-view anomalies, and informational BYOVD/LOLDrivers tags.",
            "tr": "Çalışan .sys çekirdek sürücülerini, dijital imzalarını, gizli/cross-view tutarsızlıklarını ve bilgi amaçlı BYOVD/LOLDrivers etiketlerini denetler.",
            "es": "Escáner de solo lectura para controladores .sys activos, firmas digitales, anomalías y etiquetas informativas BYOVD.",
        },
        "why": {
            "en": "Gives full visibility into high-privilege software running inside Windows kernel space.",
            "tr": "Windows çekirdeğinde en yüksek yetkiyle çalışan sürücülere tam görünürlük sağlar.",
            "es": "Aporta visibilidad total sobre el código que corre con máximos privilegios en Windows.",
        },
        "action": {
            "en": "Review unsigned or unexpected non-Microsoft drivers and verify them via official vendor sites or VirusTotal hash lookup.",
            "tr": "İmzasız veya beklenmedik üçüncü taraf sürücüleri resmi üretici sitelerinden veya SHA-256 hash ile doğrulayın.",
            "es": "Revisa controladores sin firmar o desconocidos y verifícalos en el fabricante o por hash SHA-256.",
        },
    },
    {
        "id": "app_center_uninstall",
        "cat": "features",
        "tags": "app center winget uninstaller leftovers recycle bin backup",
        "title": {
            "en": "App Center & Deep Uninstaller",
            "tr": "Uygulama Merkezi ve Derin Kaldırıcı",
            "es": "Centro de Apps y Desinstalador Profundo",
        },
        "what": {
            "en": "Combines curated bulk install/update (via official winget) with a safe uninstaller that scans leftover files and registry keys.",
            "tr": "Resmi winget üzerinden toplu kurulum/güncelleme ile güvenli artık dosya ve kayıt defteri temizliğini bir araya getirir.",
            "es": "Combina instalación/actualización masiva vía winget con una desinstalación segura y escaneo de restos.",
        },
        "why": {
            "en": "Saves time after clean Windows installs and helps remove broken apps cleanly without nuking shared system folders.",
            "tr": "Temiz kurulum sonrası zaman kazandırır ve ortak sistem klasörlerine dokunmadan kalıntıları temizler.",
            "es": "Ahorra tiempo tras formatear y elimina restos sin tocar carpetas críticas compartidas.",
        },
        "action": {
            "en": "Review leftover items carefully before cleanup — files go to the Recycle Bin and registry keys are auto-backed up as .reg.",
            "tr": "Temizlemeden önce kalıntı listesini inceleyin; dosyalar Geri Dönüşüm Kutusu'na gider ve kayıt anahtarları .reg olarak yedeklenir.",
            "es": "Revisa la lista antes de limpiar; los archivos van a la Papelera y el registro se respalda en .reg.",
        },
    },
]


def _pick(mapping: dict[str, str], lang: str) -> str:
    return mapping.get(lang) or mapping.get("en") or ""


class WhyCrashGuideDialog(QDialog):
    """Compact, searchable, theme-aware, trilingual (EN/TR/ES) in-app glossary & guide."""

    def __init__(
        self,
        translator: Any = None,
        theme: str = "dark",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._tr = translator
        self._theme = theme
        self._active_cat = "all"

        self.setMinimumSize(680, 460)
        self.resize(900, 600)
        self.setModal(False)

        self._build_ui()
        self.apply_theme(theme)
        self.retranslate_ui()

        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_search)
        if self._tr is not None and hasattr(self._tr, "language_changed"):
            try:
                self._tr.language_changed.connect(lambda _lang: self.retranslate_ui())
            except Exception:
                pass

    def _lang(self) -> str:
        code = str(getattr(self._tr, "language", "en") or "en").lower()
        return code if code in ("en", "tr", "es") else "en"

    def _ui(self, key: str, **kwargs: Any) -> str:
        if self._tr is not None and hasattr(self._tr, "t"):
            tkey = f"guide.{key}"
            res = self._tr.t(tkey, **kwargs)
            if res and res != tkey:
                return str(res)
        raw = _pick(_UI_STRINGS.get(key, {}), self._lang())
        if kwargs:
            try:
                return raw.format(**kwargs)
            except Exception:
                return raw
        return raw

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # Top header
        hdr = QHBoxLayout()
        hdr.setSpacing(10)
        tcol = QVBoxLayout()
        tcol.setSpacing(2)
        self.title_lbl = QLabel()
        self.title_lbl.setStyleSheet("font-size: 18px; font-weight: 700;")
        self.subtitle_lbl = QLabel()
        self.subtitle_lbl.setWordWrap(True)
        tcol.addWidget(self.title_lbl)
        tcol.addWidget(self.subtitle_lbl)
        hdr.addLayout(tcol, 1)

        self.count_lbl = QLabel()
        self.count_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hdr.addWidget(self.count_lbl, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(hdr)

        # Search input
        self.search_input = QLineEdit()
        self.search_input.setClearButtonEnabled(True)
        self.search_input.textChanged.connect(self._render_cards)
        root.addWidget(self.search_input)

        # Splitter: category sidebar + scrollable cards
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        self.cat_list = QListWidget()
        self.cat_list.setMinimumWidth(165)
        self.cat_list.setMaximumWidth(230)
        self.cat_list.currentRowChanged.connect(self._on_category_changed)
        splitter.addWidget(self.cat_list)

        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.cards_container = QWidget()
        self.cards_layout = QVBoxLayout(self.cards_container)
        self.cards_layout.setContentsMargins(4, 2, 8, 8)
        self.cards_layout.setSpacing(10)
        self.scroll.setWidget(self.cards_container)
        splitter.addWidget(self.scroll)

        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        root.addWidget(splitter, 1)

        # Footer
        foot = QHBoxLayout()
        foot.addStretch(1)
        self.close_btn = QPushButton()
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.setMinimumWidth(96)
        self.close_btn.clicked.connect(self.close)
        foot.addWidget(self.close_btn)
        root.addLayout(foot)

    def _focus_search(self) -> None:
        self.search_input.setFocus()
        self.search_input.selectAll()

    def _populate_categories(self) -> None:
        lang = self._lang()
        self.cat_list.blockSignals(True)
        self.cat_list.clear()
        sel_row = 0
        for idx, (cid, names) in enumerate(_CATEGORIES):
            item = QListWidgetItem(_pick(names, lang))
            item.setData(Qt.ItemDataRole.UserRole, cid)
            self.cat_list.addItem(item)
            if cid == self._active_cat:
                sel_row = idx
        self.cat_list.setCurrentRow(sel_row)
        self.cat_list.blockSignals(False)

    def _on_category_changed(self, row: int) -> None:
        if row < 0:
            return
        item = self.cat_list.item(row)
        if item is not None:
            self._active_cat = str(item.data(Qt.ItemDataRole.UserRole) or "all")
            self._render_cards()

    def filtered_topic_ids(self) -> list[str]:
        """Return matching topic IDs for the active category and search query."""
        lang = self._lang()
        q = self.search_input.text().strip().lower()
        ids: list[str] = []
        for topic in _GUIDE_TOPICS:
            if self._active_cat != "all" and topic["cat"] != self._active_cat:
                continue
            if q:
                hay = " ".join(
                    [
                        topic["tags"],
                        _pick(topic["title"], lang),
                        _pick(topic["what"], lang),
                        _pick(topic["why"], lang),
                        _pick(topic["action"], lang),
                        _pick(topic["title"], "en"),
                    ]
                ).lower()
                if q not in hay:
                    continue
            ids.append(topic["id"])
        return ids

    def _cat_label(self, cat_id: str) -> str:
        lang = self._lang()
        for cid, names in _CATEGORIES:
            if cid == cat_id:
                return _pick(names, lang)
        return cat_id

    def _clear_cards(self) -> None:
        while self.cards_layout.count():
            child = self.cards_layout.takeAt(0)
            w = child.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _render_cards(self) -> None:
        self._clear_cards()
        lang = self._lang()
        p = get_palette(self._theme)
        matched_ids = set(self.filtered_topic_ids())
        topics = [t for t in _GUIDE_TOPICS if t["id"] in matched_ids]

        self.count_lbl.setText(self._ui("count", n=len(topics)))

        if not topics:
            empty = QLabel(self._ui("no_match"))
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setWordWrap(True)
            empty.setStyleSheet(f"color: {p['text_muted']}; font-size: 13px; padding: 36px;")
            self.cards_layout.addWidget(empty)
            self.cards_layout.addStretch(1)
            return

        lbl_what = self._ui("lbl_what")
        lbl_why = self._ui("lbl_why")
        lbl_action = self._ui("lbl_action")

        for topic in topics:
            card = QFrame()
            card.setProperty("guideCard", True)
            card.setStyleSheet(
                f"QFrame[guideCard='true'] {{ background: {p['card']}; "
                f"border: 1px solid {p['border']}; border-radius: 10px; }}"
            )
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(6)

            top_row = QHBoxLayout()
            t_lbl = QLabel(_pick(topic["title"], lang))
            t_lbl.setWordWrap(True)
            t_lbl.setStyleSheet(f"font-size: 14px; font-weight: 700; color: {p['text']}; border: none;")
            top_row.addWidget(t_lbl, 1)

            badge = QLabel(self._cat_label(topic["cat"]))
            badge.setStyleSheet(
                f"background: {p['accent_soft']}; color: {p['accent']}; "
                f"border: 1px solid {p['accent']}; border-radius: 8px; "
                f"padding: 2px 8px; font-size: 10px; font-weight: 700;"
            )
            top_row.addWidget(badge, 0, Qt.AlignmentFlag.AlignTop)
            cl.addLayout(top_row)

            def _row(label_txt: str, body_txt: str, accent_hex: str) -> QLabel:
                lbl = QLabel(
                    f"<span style='color:{accent_hex};font-weight:700;'>{label_txt}</span> "
                    f"<span style='color:{p['text']};'>{body_txt}</span>"
                )
                lbl.setWordWrap(True)
                lbl.setTextFormat(Qt.TextFormat.RichText)
                lbl.setStyleSheet("font-size: 12px; line-height: 1.4; border: none;")
                return lbl

            cl.addWidget(_row(lbl_what, _pick(topic["what"], lang), p["accent"]))
            cl.addWidget(_row(lbl_why, _pick(topic["why"], lang), p["warning"]))
            cl.addWidget(_row(lbl_action, _pick(topic["action"], lang), p["healthy"]))

            self.cards_layout.addWidget(card)

        self.cards_layout.addStretch(1)

    def apply_theme(self, theme: str) -> None:
        self._theme = theme
        p = get_palette(theme)
        self.setStyleSheet(
            f"QDialog {{ background: {p['bg']}; color: {p['text']}; }}"
            f"QLabel {{ color: {p['text']}; background: transparent; }}"
            f"QLineEdit {{ background: {p['input_bg']}; color: {p['text']}; "
            f"border: 1px solid {p['border']}; border-radius: 8px; padding: 7px 10px; font-size: 13px; }}"
            f"QLineEdit:focus {{ border-color: {p['accent']}; }}"
            f"QListWidget {{ background: {p['card']}; color: {p['text']}; "
            f"border: 1px solid {p['border']}; border-radius: 10px; padding: 4px; font-size: 12px; }}"
            f"QListWidget::item {{ padding: 8px 10px; border-radius: 6px; }}"
            f"QListWidget::item:selected {{ background: {p['primary']}; color: #ffffff; font-weight: 700; }}"
            f"QListWidget::item:hover:!selected {{ background: {p['hover_col']}; }}"
            f"QScrollArea {{ background: transparent; border: none; }}"
            f"QPushButton {{ background: {p['card_alt']}; color: {p['text']}; "
            f"border: 1px solid {p['border']}; border-radius: 8px; padding: 6px 14px; font-weight: 600; }}"
            f"QPushButton:hover {{ border-color: {p['accent']}; }}"
        )
        self.subtitle_lbl.setStyleSheet(f"color: {p['text_muted']}; font-size: 12px;")
        self.count_lbl.setStyleSheet(
            f"background: {p['card_alt']}; color: {p['text_muted']}; "
            f"border: 1px solid {p['border']}; border-radius: 8px; padding: 4px 10px; font-size: 11px; font-weight: 600;"
        )
        self._render_cards()

    def retranslate_ui(self) -> None:
        self.setWindowTitle(self._ui("title"))
        self.title_lbl.setText(self._ui("title"))
        self.subtitle_lbl.setText(self._ui("subtitle"))
        self.search_input.setPlaceholderText(self._ui("search_ph"))
        self.close_btn.setText(self._ui("close"))
        self._populate_categories()
        self._render_cards()
