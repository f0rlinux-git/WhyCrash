"""Root-cause incident correlation engine: clusters related events & BSOD dumps into actionable incidents."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    from .analyzer import DiagnosticFinding, DumpFinding

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CONF_RANK = {"high": 0, "medium": 1, "low": 2}

_HARDWARE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(Intel\(?R?\)?\s+Wi-Fi\s+[0-9A-Za-z\-]+(?:\s+[A-Z0-9]+)?)", re.IGNORECASE), "wifi_intel"),
    (re.compile(r"(Intel\(?R?\)?\s+Ethernet\s+[A-Za-z0-9\-\s]{3,28})", re.IGNORECASE), "network_stack"),
    (re.compile(r"(Realtek\s+[A-Za-z0-9\-\s]{3,32}(?:Wi-Fi|Ethernet|GbE|PCIe|Audio|Wireless)?)", re.IGNORECASE), "net_realtek"),
    (re.compile(r"(Killer\s+[A-Za-z0-9\-\s]{3,28})", re.IGNORECASE), "network_stack"),
    (re.compile(r"(Qualcomm\s+[A-Za-z0-9\-\s]{3,28})", re.IGNORECASE), "network_stack"),
    (re.compile(r"(NVIDIA\s+GeForce\s+(?:RTX|GTX)\s*\d{3,4}(?:\s*(?:Ti|SUPER))?)", re.IGNORECASE), "gpu_nvidia"),
    (re.compile(r"(NVIDIA\s+GeForce\s+[A-Za-z0-9\s]{3,22})", re.IGNORECASE), "gpu_nvidia"),
    (re.compile(r"(AMD\s+Radeon\s+(?:RX|PRO)?\s*[A-Za-z0-9\s]{3,24})", re.IGNORECASE), "gpu_amd"),
    (re.compile(r"(Intel\(?R?\)?\s+(?:Arc|Iris|UHD)\s+[A-Za-z0-9\s]{2,22})", re.IGNORECASE), "gpu_intel"),
    (re.compile(r"(PCI\s+Express\s+Root\s+Port)", re.IGNORECASE), "whea_hardware"),
]

_FAMILY_META: dict[str, dict] = {
    "gpu_nvidia": {
        "category": "drivers",
        "default_hw": "NVIDIA GPU (nvlddmkm.sys)",
        "title": {
            "en": "NVIDIA GPU Display & Crash Cluster",
            "tr": "NVIDIA Ekran Kartı ve Çökme Kümesi",
            "es": "Grupo de fallos y bloqueos de GPU NVIDIA",
        },
        "probable_cause": {
            "en": "GPU driver timeout (TDR), unstable overclock, or power delivery transient",
            "tr": "Ekran kartı sürücü zaman aşımı (TDR), kararsız hız aşırtma veya güç dalgalanması",
            "es": "Tiempo de espera del controlador GPU (TDR), overclock inestable o pico de energía",
        },
        "causes": {
            "en": [
                "Corrupted or outdated NVIDIA display driver (nvlddmkm.sys).",
                "GPU TDR timeout caused by heavy shader load or hardware acceleration conflicts.",
                "Unstable PCIe power state (ASPM) or insufficient PSU rail stability.",
            ],
            "tr": [
                "Bozulmuş veya eski NVIDIA ekran kartı sürücüsü (nvlddmkm.sys).",
                "Ağır GPU yükü veya donanım hızlandırma çakışması kaynaklı TDR zaman aşımı.",
                "Kararsız PCIe güç yönetimi (ASPM) veya yetersiz güç beslemesi.",
            ],
            "es": [
                "Controlador NVIDIA dañado o desactualizado (nvlddmkm.sys).",
                "Tiempo de espera TDR por carga elevada o conflicto de aceleración por hardware.",
                "Estado de energía PCIe (ASPM) inestable o alimentación insuficiente.",
            ],
        },
        "fixes": {
            "en": [
                "Perform a clean GPU driver install using the official NVIDIA package or DDU in Safe Mode.",
                "Disable GPU/RAM overclocking temporarily and check GPU temperatures under load.",
                "In Windows Power Plan, set PCI Express Link State Power Management to Off.",
            ],
            "tr": [
                "Güvenli Mod'da DDU ile temizleyip resmi NVIDIA sürücüsünü temiz kurun.",
                "GPU/RAM hız aşırtmasını geçici olarak kapatıp yük altında sıcaklıkları kontrol edin.",
                "Windows Güç Planında PCI Express Bağlantı Durumu Güç Yönetimi ayarını Kapalı yapın.",
            ],
            "es": [
                "Realiza una instalación limpia del controlador NVIDIA (usando DDU en Modo Seguro).",
                "Desactiva temporalmente cualquier overclock y revisa las temperaturas bajo carga.",
                "En el plan de energía de Windows, desactiva la administración de energía PCI Express.",
            ],
        },
    },
    "gpu_amd": {
        "category": "drivers",
        "default_hw": "AMD Radeon GPU (amdkmdag.sys)",
        "title": {
            "en": "AMD Radeon Display & Stability Cluster",
            "tr": "AMD Radeon Görüntü ve Kararlılık Kümesi",
            "es": "Grupo de estabilidad y vídeo AMD Radeon",
        },
        "probable_cause": {
            "en": "AMD driver reset (amdkmdag.sys), Windows Update overwrite, or power tuning",
            "tr": "AMD sürücü sıfırlaması (amdkmdag.sys), Windows Update ezmesi veya güç ayarı",
            "es": "Reinicio del controlador AMD (amdkmdag.sys), sobrescritura de Windows Update o energía",
        },
        "causes": {
            "en": [
                "Windows Update replacing Adrenalin driver components with an older build.",
                "MPO / hardware acceleration conflicts in browsers or overlays.",
            ],
            "tr": [
                "Windows Update'in Adrenalin sürücü bileşenlerini eski bir sürümle ezmesi.",
                "Tarayıcılarda veya overlay uygulamalarında MPO / donanım hızlandırma çakışması.",
            ],
            "es": [
                "Windows Update reemplazando componentes del controlador Adrenalin por una versión antigua.",
                "Conflictos de MPO o aceleración por hardware en navegadores u overlays.",
            ],
        },
        "fixes": {
            "en": [
                "Reinstall the latest AMD Software: Adrenalin Edition using Factory Reset option.",
                "Disable browser hardware acceleration and test stability.",
            ],
            "tr": [
                "En güncel AMD Adrenalin sürücüsünü Fabrika Ayarlarına Sıfırla seçeneğiyle yeniden kurun.",
                "Tarayıcı donanım hızlandırmasını kapatıp kararlılığı test edin.",
            ],
            "es": [
                "Reinstala la última versión de AMD Adrenalin con la opción de restablecimiento de fábrica.",
                "Desactiva la aceleración por hardware del navegador y comprueba la estabilidad.",
            ],
        },
    },
    "gpu_intel": {
        "category": "drivers",
        "default_hw": "Intel Graphics",
        "title": {
            "en": "Intel Graphics Driver Cluster",
            "tr": "Intel Grafik Sürücüsü Kümesi",
            "es": "Grupo de controlador de gráficos Intel",
        },
        "probable_cause": {
            "en": "Intel display driver hang or power-state wake failure",
            "tr": "Intel görüntü sürücüsü kilitlenmesi veya uykudan uyanma hatası",
            "es": "Bloqueo del controlador gráfico Intel o fallo al reanudar desde suspensión",
        },
        "causes": {
            "en": ["Outdated Intel iGPU/Arc driver or sleep/resume power transition issue."],
            "tr": ["Eski Intel iGPU/Arc sürücüsü veya uyku/uyanma güç geçişi sorunu."],
            "es": ["Controlador Intel iGPU/Arc desactualizado o fallo de transición de energía."],
        },
        "fixes": {
            "en": ["Update Intel Graphics Driver directly from Intel or your laptop OEM."],
            "tr": ["Intel grafik sürücüsünü doğrudan Intel veya dizüstü üreticisi sitesinden güncelleyin."],
            "es": ["Actualiza el controlador Intel desde Intel o el fabricante del equipo."],
        },
    },
    "wifi_intel": {
        "category": "network",
        "default_hw": "Intel Wi-Fi Adapter (Netwtw)",
        "title": {
            "en": "Intel Wi-Fi Connectivity Issue",
            "tr": "Intel Wi-Fi Bağlantı Sorunu",
            "es": "Problema de conectividad Intel Wi-Fi",
        },
        "probable_cause": {
            "en": "Driver & Power Management (sleep/resume adapter reset)",
            "tr": "Sürücü ve Güç Yönetimi (uyku/uyanma adaptör sıfırlaması)",
            "es": "Controlador y administración de energía (reinicio tras suspensión)",
        },
        "causes": {
            "en": [
                "Windows putting the wireless adapter to sleep to save power.",
                "Outdated Intel Wireless driver causing NDIS resets and DNS timeouts.",
                "6 GHz / 5 GHz roaming aggressiveness or router handshake drops.",
            ],
            "tr": [
                "Windows'un güç tasarrufu için kablosuz ağ kartını uykuya alması.",
                "Eski Intel kablosuz sürücüsü kaynaklı NDIS sıfırlamaları ve DNS zaman aşımları.",
                "5 GHz / 6 GHz dolaşım hassasiyeti veya modem el sıkışma kopmaları.",
            ],
            "es": [
                "Windows suspendiendo el adaptador inalámbrico para ahorrar energía.",
                "Controlador Intel desactualizado causando reinicios NDIS y tiempos de espera DNS.",
                "Problemas de roaming en 5/6 GHz o cortes de negociación con el router.",
            ],
        },
        "fixes": {
            "en": [
                "Open Device Manager -> Network Adapters -> Properties -> Power Management and uncheck 'Allow the computer to turn off this device to save power'.",
                "Update the Intel Wi-Fi driver from Intel Download Center.",
                "Disable Fast Startup or test switching Wi-Fi channel width / band.",
            ],
            "tr": [
                "Aygıt Yöneticisi -> Ağ Bağdaştırıcıları -> Özellikler -> Güç Yönetimi bölümünden 'Güç kazancı sağlamak için bilgisayar bu aygıtı kapatsın' seçeneğini kapatın.",
                "Intel Wi-Fi sürücüsünü Intel İndirme Merkezi'nden güncelleyin.",
                "Hızlı Başlatma'yı kapatın veya modem kanal/bant genişliğini değiştirerek test edin.",
            ],
            "es": [
                "En Administrador de dispositivos -> Adaptadores de red -> Propiedades -> Administración de energía, desmarca permitir que el equipo apague el dispositivo.",
                "Actualiza el controlador Intel Wi-Fi desde el sitio oficial de Intel.",
                "Desactiva el Inicio rápido o prueba cambiar el canal/banda Wi-Fi.",
            ],
        },
    },
    "net_realtek": {
        "category": "network",
        "default_hw": "Realtek Network Adapter",
        "title": {
            "en": "Realtek Network Adapter Instability",
            "tr": "Realtek Ağ Bağdaştırıcısı Kararsızlığı",
            "es": "Inestabilidad del adaptador de red Realtek",
        },
        "probable_cause": {
            "en": "Realtek driver or Energy-Efficient Ethernet (EEE) power saving drop",
            "tr": "Realtek sürücüsü veya Enerji Verimli Ethernet (EEE) güç kesintisi",
            "es": "Controlador Realtek o corte por ahorro de energía (EEE)",
        },
        "causes": {
            "en": ["Outdated Realtek driver or aggressive EEE/Green Ethernet power settings."],
            "tr": ["Eski Realtek sürücüsü veya agresif EEE / Green Ethernet güç tasarrufu ayarları."],
            "es": ["Controlador Realtek antiguo o configuración agresiva de EEE/Green Ethernet."],
        },
        "fixes": {
            "en": ["Install the latest Realtek driver and disable Energy-Efficient Ethernet in adapter settings."],
            "tr": ["En güncel Realtek sürücüsünü kurun ve adaptör ayarlarında Energy-Efficient Ethernet'i kapatın."],
            "es": ["Instala el controlador Realtek más reciente y desactiva Energy-Efficient Ethernet."],
        },
    },
    "network_stack": {
        "category": "network",
        "default_hw": "Network Stack (NDIS / DNS / TCP-IP)",
        "title": {
            "en": "Network & DNS Connectivity Cluster",
            "tr": "Ağ ve DNS Bağlantı Kümesi",
            "es": "Grupo de conectividad de red y DNS",
        },
        "probable_cause": {
            "en": "Network adapter reset, DNS resolution timeout, or VPN/firewall filter conflict",
            "tr": "Ağ kartı sıfırlaması, DNS zaman aşımı veya VPN/güvenlik duvarı çakışması",
            "es": "Reinicio de adaptador, tiempo de espera DNS o conflicto de VPN/cortafuegos",
        },
        "causes": {
            "en": [
                "Intermittent link drops triggering NDIS resets and DNS client warnings.",
                "Stale DNS cache or third-party VPN/antivirus filter driver.",
            ],
            "tr": [
                "Geçici hat kopmalarının NDIS sıfırlamalarını ve DNS uyarılarını tetiklemesi.",
                "Eski DNS önbelleği veya üçüncü parti VPN/antivirüs filtre sürücüsü.",
            ],
            "es": [
                "Cortes intermitentes provocando reinicios NDIS y advertencias DNS.",
                "Caché DNS obsoleta o controlador de filtro de VPN/antivirus.",
            ],
        },
        "fixes": {
            "en": [
                "Run 'ipconfig /flushdns' and 'netsh winsock reset' from an elevated terminal.",
                "Update your network driver and disable power saving on the adapter.",
            ],
            "tr": [
                "Yönetici terminalinde 'ipconfig /flushdns' ve 'netsh winsock reset' komutlarını çalıştırın.",
                "Ağ sürücüsünü güncelleyin ve adaptörde güç tasarrufunu kapatın.",
            ],
            "es": [
                "Ejecuta 'ipconfig /flushdns' y 'netsh winsock reset' en una terminal de administrador.",
                "Actualiza el controlador de red y desactiva el ahorro de energía del adaptador.",
            ],
        },
    },
    "storage_stack": {
        "category": "drivers",
        "default_hw": "Storage Controller / SSD (disk / nvme / NTFS)",
        "title": {
            "en": "Storage I/O & Disk Health Cluster",
            "tr": "Depolama G/Ç ve Disk Sağlığı Kümesi",
            "es": "Grupo de E/S de almacenamiento y salud de disco",
        },
        "probable_cause": {
            "en": "NVMe/SATA controller timeout, cable issue, or disk bad-block retries",
            "tr": "NVMe/SATA denetleyici zaman aşımı, kablo sorunu veya disk yeniden denemeleri",
            "es": "Tiempo de espera de controlador NVMe/SATA, cable defectuoso o reintentos de disco",
        },
        "causes": {
            "en": [
                "Slow or failing SSD/HDD responding with I/O retries (Event 153 / 129).",
                "Outdated storage/chipset driver or unstable SATA cable/slot.",
            ],
            "tr": [
                "Yavaşlayan veya arızalanan SSD/HDD'nin G/Ç yeniden denemeleri üretmesi (Olay 153 / 129).",
                "Eski depolama/chipset sürücüsü veya gevşek SATA kablosu/yuvası.",
            ],
            "es": [
                "SSD/HDD lento o fallando generando reintentos de E/S (Evento 153 / 129).",
                "Controlador de almacenamiento/chipset antiguo o cable SATA inestable.",
            ],
        },
        "fixes": {
            "en": [
                "Check SMART health immediately and back up important data.",
                "Update chipset/NVMe firmware and run 'chkdsk /scan'.",
            ],
            "tr": [
                "Hemen SMART sağlığını kontrol edin ve önemli verilerinizi yedekleyin.",
                "Chipset/NVMe firmware güncelleyin ve 'chkdsk /scan' çalıştırın.",
            ],
            "es": [
                "Revisa el estado SMART de inmediato y haz copia de seguridad de tus datos.",
                "Actualiza el firmware chipset/NVMe y ejecuta 'chkdsk /scan'.",
            ],
        },
    },
    "whea_hardware": {
        "category": "drivers",
        "default_hw": "PCI Express / Hardware Subsystem",
        "title": {
            "en": "Hardware / PCIe WHEA Error Cluster",
            "tr": "Donanım / PCIe WHEA Hata Kümesi",
            "es": "Grupo de errores de hardware / PCIe WHEA",
        },
        "probable_cause": {
            "en": "PCIe link power-state correction, riser/slot seating, or BIOS/firmware quirk",
            "tr": "PCIe bağlantı güç düzeltmesi, yuva/riser temassızlığı veya BIOS/firmware uyumsuzluğu",
            "es": "Corrección de energía PCIe, mal asiento de ranura/riser o versión de BIOS",
        },
        "causes": {
            "en": [
                "PCIe Active State Power Management (ASPM) triggering corrected AER errors.",
                "GPU/NVMe card seating, riser cable noise, or outdated motherboard BIOS.",
            ],
            "tr": [
                "PCIe ASPM güç yönetiminin düzeltilmiş AER hatalarını tetiklemesi.",
                "Ekran kartı/NVMe yuva teması, riser kablo paraziti veya eski anakart BIOS'u.",
            ],
            "es": [
                "PCIe ASPM provocando errores AER corregidos.",
                "Asiento de tarjeta GPU/NVMe, cable riser o BIOS de placa base desactualizada.",
            ],
        },
        "fixes": {
            "en": [
                "Update motherboard BIOS/UEFI and chipset drivers.",
                "Set PCI Express Link State Power Management to Off in Windows Power Options.",
            ],
            "tr": [
                "Anakart BIOS/UEFI ve chipset sürücülerini güncelleyin.",
                "Windows Güç Seçeneklerinde PCI Express Bağlantı Durumu Güç Yönetimi ayarını Kapalı yapın.",
            ],
            "es": [
                "Actualiza la BIOS/UEFI de la placa base y los controladores de chipset.",
                "Desactiva la administración de energía del estado del vínculo PCI Express.",
            ],
        },
    },
    "kernel_power_crash": {
        "category": "stability",
        "default_hw": "Windows Kernel / Power Subsystem",
        "title": {
            "en": "Unexpected Reboot & Kernel Crash Cluster",
            "tr": "Beklenmeyen Yeniden Başlatma ve Kernel Çökme Kümesi",
            "es": "Grupo de reinicios inesperados y fallos de kernel",
        },
        "probable_cause": {
            "en": "Critical kernel bugcheck, power loss, or unstable driver shutdown",
            "tr": "Kritik çekirdek hatası (bugcheck), güç kesintisi veya kararsız sürücü kapanması",
            "es": "Error crítico de kernel (bugcheck), pérdida de energía o controlador inestable",
        },
        "causes": {
            "en": [
                "System rebooted unexpectedly (Kernel-Power 41 paired with EventLog 6008 / WER 1001).",
                "Hardware power delivery issue, overheating, or kernel driver crash.",
            ],
            "tr": [
                "Sistem beklenmedik şekilde yeniden başladı (Kernel-Power 41 ile EventLog 6008 / WER 1001).",
                "Donanım güç besleme sorunu, aşırı ısınma veya çekirdek sürücüsü çökmesi.",
            ],
            "es": [
                "El sistema se reinició inesperadamente (Kernel-Power 41 junto con EventLog 6008 / WER 1001).",
                "Problema de alimentación, sobrecalentamiento o fallo de controlador de kernel.",
            ],
        },
        "fixes": {
            "en": [
                "Inspect the correlated BSOD minidump and update the suspected driver.",
                "Check PSU cabling, CPU/GPU temperatures, and disable XMP/overclock temporarily.",
            ],
            "tr": [
                "İlişkili BSOD minidump dosyasını inceleyip şüpheli sürücüyü güncelleyin.",
                "PSU kablolarını ve CPU/GPU sıcaklıklarını kontrol edin; XMP/OC ayarını geçici kapatın.",
            ],
            "es": [
                "Inspecciona el minidump BSOD relacionado y actualiza el controlador sospechoso.",
                "Revisa cables de fuente, temperaturas CPU/GPU y desactiva XMP/OC temporalmente.",
            ],
        },
    },
    "audio_stack": {
        "category": "drivers",
        "default_hw": "Audio Subsystem",
        "title": {
            "en": "Audio Driver & Service Cluster",
            "tr": "Ses Sürücüsü ve Servis Kümesi",
            "es": "Grupo de controladores y servicio de audio",
        },
        "probable_cause": {
            "en": "Audio endpoint driver crash or Windows Audio service restart",
            "tr": "Ses sürücüsü çökmesi veya Windows Ses servisinin yeniden başlaması",
            "es": "Fallo del controlador de audio o reinicio del servicio de audio de Windows",
        },
        "causes": {
            "en": ["Conflicting HD Audio / USB headset driver or audio enhancement module."],
            "tr": ["Çakışan HD Audio / USB kulaklık sürücüsü veya ses geliştirme modülü."],
            "es": ["Conflicto de controlador de audio HD / USB o mejora de audio."],
        },
        "fixes": {
            "en": ["Update audio drivers and test disabling Audio Enhancements in Sound Settings."],
            "tr": ["Ses sürücülerini güncelleyin ve Ses Ayarlarında ses iyileştirmelerini kapatarak test edin."],
            "es": ["Actualiza los controladores de audio y prueba desactivar mejoras de audio."],
        },
    },
    "usb_stack": {
        "category": "drivers",
        "default_hw": "USB Controller / Peripheral",
        "title": {
            "en": "USB Controller & Power Cluster",
            "tr": "USB Denetleyici ve Güç Kümesi",
            "es": "Grupo de controlador USB y energía",
        },
        "probable_cause": {
            "en": "USB selective suspend or faulty hub/cable disconnect loop",
            "tr": "USB seçmeli askıya alma veya arızalı hub/kablo kopma döngüsü",
            "es": "Suspensión selectiva USB o bucle de desconexión de concentrador/cable",
        },
        "causes": {
            "en": ["Insufficient USB bus power or aggressive selective suspend policy."],
            "tr": ["Yetersiz USB güç beslemesi veya agresif seçmeli askıya alma ilkesi."],
            "es": ["Energía USB insuficiente o política agresiva de suspensión selectiva."],
        },
        "fixes": {
            "en": ["Disable USB Selective Suspend in Power Options and test without passive USB hubs."],
            "tr": ["Güç Seçeneklerinde USB Seçmeli Askıya Alma ayarını kapatın ve pasif hub olmadan test edin."],
            "es": ["Desactiva la suspensión selectiva USB y prueba sin concentradores pasivos."],
        },
    },
    "gpu_watchdog": {
        "category": "drivers",
        "default_hw": "GPU Display Pipeline (LiveKernel)",
        "title": {
            "en": "Silent GPU Driver Reset (Watchdog / TDR)",
            "tr": "Sessiz GPU Sürücü Sıfırlaması (Watchdog / TDR)",
            "es": "Reinicio silencioso del controlador GPU (Watchdog / TDR)",
        },
        "probable_cause": {
            "en": "Graphics engine hung and was recovered silently via Windows LiveKernelReports",
            "tr": "Grafik motoru yanıt vermedi ve Windows LiveKernelReports üzerinden sessizce kurtarıldı",
            "es": "El motor gráfico dejó de responder y se recuperó silenciosamente (LiveKernelReports)",
        },
        "causes": {
            "en": [
                "Transient GPU driver hang (0x141 / 0x117) or black-screen live dump (0x193 / 0x1A8).",
                "Overclocking, unstable undervolt, or shader compilation stall under load.",
            ],
            "tr": [
                "Geçici GPU sürücü kilitlenmesi (0x141 / 0x117) veya siyah ekran canlı dökümü (0x193 / 0x1A8).",
                "Hız aşırtma, kararsız voltaj düşürme veya yük altında gölgelendirici takılması.",
            ],
            "es": [
                "Bloqueo temporal del controlador GPU (0x141 / 0x117) o volcado de pantalla negra (0x193 / 0x1A8).",
                "Overclock, undervolt inestable o bloqueo en compilación de shaders bajo carga.",
            ],
        },
        "fixes": {
            "en": [
                "Update or cleanly reinstall the GPU driver (NVIDIA / AMD / Intel).",
                "Check GPU temperatures and disable hardware acceleration in affected apps if recurring.",
            ],
            "tr": [
                "Ekran kartı sürücüsünü (NVIDIA / AMD / Intel) güncelleyin veya temiz kurun.",
                "GPU sıcaklıklarını kontrol edin; tekrarlarsa ilgili uygulamalarda donanım hızlandırmayı kapatın.",
            ],
            "es": [
                "Actualiza o reinstala limpiamente el controlador de GPU (NVIDIA / AMD / Intel).",
                "Revisa las temperaturas de la GPU y desactiva la aceleración por hardware si persiste.",
            ],
        },
    },
    "usb_controller": {
        "category": "drivers",
        "default_hw": "USB 3.x Host Controller (USBHUB3)",
        "title": {
            "en": "USB 3.x Driver LiveKernel Fault",
            "tr": "USB 3.x Sürücü LiveKernel Hatası",
            "es": "Fallo LiveKernel del controlador USB 3.x",
        },
        "probable_cause": {
            "en": "BUGCODE_USB3_DRIVER (0x144) triggered by a malfunctioning USB device, hub, or chipset driver",
            "tr": "Arızalı bir USB aygıtı, hub veya yonga seti sürücüsünün tetiklediği BUGCODE_USB3_DRIVER (0x144)",
            "es": "BUGCODE_USB3_DRIVER (0x144) provocado por un dispositivo USB, hub o controlador de chipset",
        },
        "causes": {
            "en": [
                "Unstable USB3 hub/dock firmware or damaged cable causing controller reset.",
                "Outdated motherboard chipset or USB host controller drivers.",
            ],
            "tr": [
                "Kararsız USB3 hub/dock yazılımı veya denetleyici sıfırlamasına yol açan hasarlı kablo.",
                "Eski anakart yonga seti veya USB ana denetleyici sürücüleri.",
            ],
            "es": [
                "Firmware inestable de hub/dock USB3 o cable dañado que reinicia el controlador.",
                "Controladores de chipset o controlador host USB desactualizados.",
            ],
        },
        "fixes": {
            "en": [
                "Update motherboard chipset drivers and disconnect passive USB hubs to isolate the device.",
                "Disable USB Selective Suspend in Power Options.",
            ],
            "tr": [
                "Anakart yonga seti sürücülerini güncelleyin ve sorunu izole etmek için pasif USB hub'ları çıkarın.",
                "Güç Seçeneklerinde USB Seçmeli Askıya Alma ayarını kapatın.",
            ],
            "es": [
                "Actualiza los controladores del chipset y desconecta hubs USB pasivos para aislar el fallo.",
                "Desactiva la suspensión selectiva USB en Opciones de energía.",
            ],
        },
    },
}


@dataclass(slots=True)
class IncidentEventRef:
    timestamp: datetime
    provider: str
    event_id: int
    severity: str
    title: str
    finding_id: str
    is_dump: bool = False
    count: int = 1


@dataclass(slots=True)
class CorrelatedIncident:
    incident_id: str
    title: dict[str, str]
    category: str
    affected_hardware: str
    probable_cause: dict[str, str]
    causes: dict[str, list[str]]
    fixes: dict[str, list[str]]
    confidence: str  # high | medium | low
    status: str  # critical | investigate | monitor
    severity: str  # critical | high | medium | low
    related_event_count: int
    distinct_sources: int
    first_seen: datetime
    last_seen: datetime
    timeline: list[IncidentEventRef] = field(default_factory=list)
    drivers: list[str] = field(default_factory=list)
    update_correlated: bool = False


def _extract_hardware_hint(text: str) -> tuple[str, str]:
    """Return (hardware_display_name, family_key) if a known hardware device appears."""
    if not text:
        return "", ""
    for pattern, family in _HARDWARE_PATTERNS:
        m = pattern.search(text)
        if m:
            hw = re.sub(r"\s+", " ", m.group(1)).strip(" .,:;")
            return hw, family
    return "", ""


def _classify_family_from_finding(f: DiagnosticFinding) -> tuple[str, str]:
    """Determine (family_key, hardware_name) for a DiagnosticFinding."""
    raw = f"{f.group.provider} {f.group.sample_message}"
    hw_name, hw_family = _extract_hardware_hint(raw)
    low = raw.lower()
    prov = (f.group.provider or "").lower()
    drvs = " ".join(d.lower() for d in f.detected_drivers)

    if "nvlddmkm" in low or "nvlddmkm" in drvs or (prov == "display" and "nvidia" in low):
        return "gpu_nvidia", hw_name or "NVIDIA GPU (nvlddmkm.sys)"
    if "amdkmdag" in low or "amdkmdag" in drvs or ("amd" in prov and "display" in low):
        return "gpu_amd", hw_name or "AMD Radeon GPU (amdkmdag.sys)"
    if "igdkmd" in low or "igdkmd" in drvs:
        return "gpu_intel", hw_name or "Intel Graphics"
    if "netwtw" in low or "netwtw" in drvs or ("intel" in low and ("wi-fi" in low or "wifi" in low)):
        return "wifi_intel", hw_name or "Intel Wi-Fi (Netwtw)"
    if "rtwlan" in low or "rt640" in low or "rtk" in drvs or ("realtek" in low and ("eth" in low or "wi-fi" in low or "net" in low)):
        return "net_realtek", hw_name or "Realtek Network Adapter"
    if prov in {"ndis", "microsoft-windows-dns-client", "dns client", "tcpip", "microsoft-windows-dhcp-client", "microsoft-windows-wlan-autoconfig"} or (
        f.kb_entry and str(f.kb_entry.get("category", "")).lower() == "network"
    ):
        return hw_family or "network_stack", hw_name or ""
    if "whea" in prov:
        return "whea_hardware", hw_name or "PCI Express Root Port"
    if prov in {"disk", "nvme", "storahci", "stornvme", "ntfs", "iaStorAC".lower(), "iastora"} or (
        f.kb_entry and str(f.kb_entry.get("category", "")).lower() == "storage"
    ):
        return "storage_stack", hw_name or "Storage Controller / Disk"
    if any(k in prov for k in ("kernel-power", "wer-systemerrorreporting", "bugcheck", "volmgr")) or (
        prov == "eventlog" and f.group.event_id == 6008
    ):
        # If the crash text explicitly cites NVIDIA/AMD/Intel GPU, bind to that GPU family!
        if hw_family in {"gpu_nvidia", "gpu_amd", "gpu_intel"}:
            return hw_family, hw_name
        return "kernel_power_crash", hw_name or "Windows Kernel / Power"
    if "hdaud" in drvs or "audio" in prov or "rtkv" in drvs:
        return "audio_stack", hw_name or "Audio Subsystem"
    if "usb" in prov or "xhci" in drvs:
        return "usb_stack", hw_name or "USB Controller"
    if hw_family:
        return hw_family, hw_name

    # Dynamic bucket by first third-party .sys driver if present
    for d in f.detected_drivers:
        dl = d.lower()
        if dl.endswith(".sys") and dl not in {"ntoskrnl.exe", "hal.dll", "acpi.sys", "wdf01000.sys"}:
            return f"drv:{dl}", d

    return "", ""


def _classify_family_from_dump(df: DumpFinding) -> tuple[str, str]:
    drv = (df.dump.suspected_driver or "").lower()
    code = (df.dump.bugcheck_code or "").upper()
    if "nvlddmkm" in drv:
        return "gpu_nvidia", "NVIDIA GPU (nvlddmkm.sys)"
    if "amdkmdag" in drv:
        return "gpu_amd", "AMD Radeon GPU (amdkmdag.sys)"
    if "igdkmd" in drv:
        return "gpu_intel", "Intel Graphics"
    if "netwtw" in drv:
        return "wifi_intel", "Intel Wi-Fi (Netwtw)"
    if "rtwlan" in drv or "rt640" in drv:
        return "net_realtek", "Realtek Network Adapter"
    if code in {"0x00000124"}:
        return "whea_hardware", "CPU / PCIe Hardware (WHEA)"
    if code in {"0x00000024", "0x0000007A", "0x0000007B", "0x00000154"}:
        return "storage_stack", df.dump.suspected_driver or "Storage Subsystem"
    if code in {"0x00000141", "0x00000117", "0x00000116", "0x00000193", "0x000001A8"}:
        return "gpu_watchdog", df.dump.suspected_driver or "GPU Display Pipeline"
    if code in {"0x00000144"}:
        return "usb_controller", df.dump.suspected_driver or "USB 3.x Host Controller"
    return "kernel_power_crash", df.dump.suspected_driver or "Windows Kernel"


def _finding_short_title(f: DiagnosticFinding) -> str:
    if f.kb_entry and isinstance(f.kb_entry.get("title"), dict):
        t = f.kb_entry["title"].get("en") or next(iter(f.kb_entry["title"].values()), "")
        if t:
            return str(t)
    return f"{f.group.provider} (Event {f.group.event_id})"


def _closest_time_gap_minutes(timestamps: Iterable[datetime], target: datetime) -> float:
    best = 1e9
    for ts in timestamps:
        diff = abs((ts - target).total_seconds()) / 60.0
        if diff < best:
            best = diff
    return best


def _fallback_driver_meta(driver_name: str) -> dict:
    return {
        "category": "drivers",
        "default_hw": driver_name,
        "title": {
            "en": f"Driver Activity Cluster ({driver_name})",
            "tr": f"Sürücü Etkinlik Kümesi ({driver_name})",
            "es": f"Grupo de actividad del controlador ({driver_name})",
        },
        "probable_cause": {
            "en": f"Recurring errors referencing {driver_name}",
            "tr": f"{driver_name} sürücüsüne referans veren tekrarlayan hatalar",
            "es": f"Errores recurrentes relacionados con {driver_name}",
        },
        "causes": {
            "en": [f"Outdated, corrupted, or incompatible kernel driver: {driver_name}."],
            "tr": [f"Eski, bozuk veya uyumsuz çekirdek sürücüsü: {driver_name}."],
            "es": [f"Controlador de kernel antiguo, dañado o incompatible: {driver_name}."],
        },
        "fixes": {
            "en": [f"Update or cleanly reinstall the device package providing {driver_name}."],
            "tr": [f"{driver_name} dosyasını sağlayan aygıt sürücüsünü güncelleyin veya temiz kurun."],
            "es": [f"Actualiza o reinstala limpiamente el paquete del controlador {driver_name}."],
        },
    }


def build_incidents(
    findings: list[DiagnosticFinding],
    dump_findings: list[DumpFinding],
    now: datetime | None = None,
) -> list[CorrelatedIncident]:
    """Cluster non-noise findings and recent local BSOD dumps into root-cause incidents."""
    ref_now = now or datetime.now()
    cutoff_30d = ref_now - timedelta(days=30)

    buckets: dict[str, dict] = {}

    def _ensure_bucket(fam: str) -> dict:
        if fam not in buckets:
            buckets[fam] = {
                "findings": [],
                "dumps": [],
                "hw_names": [],
                "drivers": set(),
                "timestamps": [],
                "update_corr": False,
            }
        return buckets[fam]

    # Pass 1: Assign findings by hardware/driver family
    unassigned_kernel: list[DiagnosticFinding] = []
    for f in findings:
        if f.is_noise:
            continue
        fam, hw = _classify_family_from_finding(f)
        if not fam:
            continue
        if fam == "kernel_power_crash":
            unassigned_kernel.append(f)
            continue
        b = _ensure_bucket(fam)
        b["findings"].append(f)
        if hw:
            b["hw_names"].append(hw)
        b["drivers"].update(f.detected_drivers)
        b["timestamps"].append(f.group.last_seen)
        b["timestamps"].append(f.group.first_seen)
        if f.correlations:
            b["update_corr"] = True

    # Pass 2: Attach kernel_power_crash events to a matching hardware cluster if within ±15 min
    for f in unassigned_kernel:
        attached = False
        best_fam = ""
        best_gap = 15.1
        for fam, b in buckets.items():
            if fam in {"network_stack", "wifi_intel", "net_realtek"}:
                continue
            gap = _closest_time_gap_minutes(b["timestamps"], f.group.last_seen)
            if gap <= 15.0 and gap < best_gap:
                best_gap = gap
                best_fam = fam
        if best_fam:
            b = buckets[best_fam]
            b["findings"].append(f)
            b["drivers"].update(f.detected_drivers)
            b["timestamps"].append(f.group.last_seen)
            if f.correlations:
                b["update_corr"] = True
            attached = True
        if not attached:
            b = _ensure_bucket("kernel_power_crash")
            b["findings"].append(f)
            b["drivers"].update(f.detected_drivers)
            b["timestamps"].append(f.group.last_seen)
            if f.correlations:
                b["update_corr"] = True

    # Pass 3: Attach recent local Kernel BSOD & LiveKernelReports dumps (<= 30 days)
    for df in dump_findings:
        if df.is_external or (df.is_user_mode and not df.is_live_kernel) or df.dump.timestamp < cutoff_30d:
            continue
        fam, hw = _classify_family_from_dump(df)
        target_fam = fam
        # If dump has generic kernel family, try attaching to a hardware cluster within ±15 min
        if fam == "kernel_power_crash":
            best_gap = 15.1
            for cand_fam, b in buckets.items():
                if cand_fam in {"network_stack", "wifi_intel", "net_realtek"}:
                    continue
                gap = _closest_time_gap_minutes(b["timestamps"], df.dump.timestamp)
                if gap <= 15.0 and gap < best_gap:
                    best_gap = gap
                    target_fam = cand_fam
        b = _ensure_bucket(target_fam)
        b["dumps"].append(df)
        if hw:
            b["hw_names"].append(hw)
        if df.dump.suspected_driver:
            b["drivers"].add(df.dump.suspected_driver)
        b["timestamps"].append(df.dump.timestamp)
        if df.correlations:
            b["update_corr"] = True

    # Pass 4: Merge generic network_stack into wifi_intel / net_realtek if temporally related (±60 min)
    if "network_stack" in buckets:
        specific_net = [k for k in ("wifi_intel", "net_realtek") if k in buckets]
        if len(specific_net) == 1:
            target = buckets[specific_net[0]]
            net_b = buckets["network_stack"]
            if any(
                _closest_time_gap_minutes(target["timestamps"], ts) <= 60.0
                for ts in net_b["timestamps"]
            ) or len(specific_net) == 1:
                target["findings"].extend(net_b["findings"])
                target["drivers"].update(net_b["drivers"])
                target["timestamps"].extend(net_b["timestamps"])
                target["update_corr"] = target["update_corr"] or net_b["update_corr"]
                del buckets["network_stack"]

    # Build final CorrelatedIncident objects
    incidents: list[CorrelatedIncident] = []
    for fam, b in buckets.items():
        b_findings: list[DiagnosticFinding] = b["findings"]
        b_dumps: list[DumpFinding] = b["dumps"]
        distinct_sources = len(b_findings) + len(b_dumps)
        total_count = sum(f.group.count for f in b_findings) + len(b_dumps)

        # Require >=2 distinct sources OR >=3 repeated events with identifiable hardware
        if distinct_sources < 2 and not (total_count >= 3 and (b["hw_names"] or fam.startswith("drv:"))):
            continue

        meta = _FAMILY_META.get(fam) or _fallback_driver_meta(fam.removeprefix("drv:"))
        hw_label = next(iter(b["hw_names"]), "") or str(meta["default_hw"])

        timeline: list[IncidentEventRef] = []
        worst_sev = "low"
        for f in b_findings:
            if _SEV_RANK.get(f.severity, 3) < _SEV_RANK.get(worst_sev, 3):
                worst_sev = f.severity
            timeline.append(
                IncidentEventRef(
                    timestamp=f.group.last_seen,
                    provider=f.group.provider,
                    event_id=f.group.event_id,
                    severity=f.severity,
                    title=_finding_short_title(f),
                    finding_id=f.finding_id,
                    is_dump=False,
                    count=f.group.count,
                )
            )
        for df in b_dumps:
            worst_sev = "critical"
            timeline.append(
                IncidentEventRef(
                    timestamp=df.dump.timestamp,
                    provider=df.dump.filename,
                    event_id=0,
                    severity="critical",
                    title=f"{df.dump.bugcheck_code} {df.dump.bugcheck_name}".strip(),
                    finding_id=df.finding_id,
                    is_dump=True,
                    count=1,
                )
            )
        timeline.sort(key=lambda r: r.timestamp, reverse=True)

        if distinct_sources >= 3 or (b_dumps and b_findings):
            confidence = "high"
        elif distinct_sources == 2:
            confidence = "medium"
        else:
            confidence = "low"

        if b_dumps or worst_sev == "critical":
            status = "critical"
        elif worst_sev == "high" or total_count >= 5 or confidence == "high":
            status = "investigate"
        else:
            status = "monitor"

        first_seen = min(r.timestamp for r in timeline)
        last_seen = max(r.timestamp for r in timeline)

        incidents.append(
            CorrelatedIncident(
                incident_id=f"inc:{fam}",
                title=dict(meta["title"]),
                category=str(meta["category"]),
                affected_hardware=hw_label,
                probable_cause=dict(meta["probable_cause"]),
                causes={k: list(v) for k, v in meta["causes"].items()},
                fixes={k: list(v) for k, v in meta["fixes"].items()},
                confidence=confidence,
                status=status,
                severity=worst_sev,
                related_event_count=total_count,
                distinct_sources=distinct_sources,
                first_seen=first_seen,
                last_seen=last_seen,
                timeline=timeline,
                drivers=sorted(b["drivers"]),
                update_correlated=bool(b["update_corr"]),
            )
        )

    incidents.sort(
        key=lambda inc: (
            _SEV_RANK.get(inc.severity, 3),
            _CONF_RANK.get(inc.confidence, 2),
            -inc.related_event_count,
            -inc.last_seen.timestamp(),
        )
    )
    return incidents
