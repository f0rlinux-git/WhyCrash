<div align="center">

<img src="assets/logo.png" alt="WhyCrash Logo" width="88">

# WhyCrash

**Bilgisayarın neden çöktüğünü, donanımının sağlığını ve diskinin neyle dolduğunu tek ekranda, herkesin anlayabileceği sade bir dille gösteren ücretsiz Windows aracı.**  
*Find out why Windows crashed, check your hardware &amp; SSD health, and see what's filling your drive — all in one free, local-first app (EN / TR / ES).*  
*Descubre por qué falló Windows, revisa la salud de tu hardware y SSD, y mira qué ocupa espacio en tu disco — todo en una sola herramienta gratuita y local (EN / TR / ES).*

[![Version](https://img.shields.io/badge/Version-v2.0.0-6366f1?style=flat-square)](https://github.com/f0rlinux-git/WhyCrash/releases/tag/v2.0.0)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white)](https://github.com/f0rlinux-git/WhyCrash)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/PyQt6-Desktop%20UI-41CD52?style=flat-square)](https://riverbankcomputing.com/software/pyqt/)
[![Languages](https://img.shields.io/badge/Diller%20%7C%20Languages-EN%20%7C%20TR%20%7C%20ES-0ea5e9?style=flat-square)](./locales)
[![Privacy](https://img.shields.io/badge/Veri%20%7C%20Privacy-Local--First-22c55e?style=flat-square)](https://github.com/f0rlinux-git/WhyCrash)
[![License: MIT](https://img.shields.io/badge/Lisans-MIT-6366f1?style=flat-square)](./LICENSE)
[![Developer](https://img.shields.io/badge/Geli%C5%9Ftirici-f0rlinux-181717?style=flat-square&logo=github)](https://github.com/f0rlinux-git)

**[Türkçe](#turkce)** · **[English](#english)** · **[Español](#espanol)** · **[Ekran Görüntüleri / Screenshots / Capturas](#screenshots)** · **[İndir / Releases](https://github.com/f0rlinux-git/WhyCrash/releases)**

</div>

<a id="screenshots"></a>
<h2 align="center">WhyCrash ile Neler Yapabilirsin? · What You Can Do · ¿Qué Puedes Hacer?</h2>

### 🇹🇷 İndirdiğinde Tek Programla Nelere Bakabilirsin?

Bilgisayarın aniden kapandı, oyun oynarken ekran dondu, mavi ekran verdi ya da *"SSD'm neden bu kadar doldu?"* diye merak ediyorsun. Normalde bunun için Windows'un karmaşık menüleri arasında kaybolman veya 4-5 farklı program kurman gerekir. **WhyCrash**, tüm bunları **tek bir ekranda, sade ve anlaşılır bir dille** önüne serer:

| Özellik | Günlük Hayatta İşine Nasıl Yarar? |
| :--- | :--- |
| **🔵 Mavi Ekran (BSOD), Gizli Çökmeler & Fotoğraftan Okuma** | Bilgisayarın neden kapandığını ve hangi sürücü/dosyanın suçlu olduğunu tek tıkla görürsün. Mavi ekran vermeden gerçekleşen **sessiz ekran kartı/USB çökmelerini (`LiveKernelReports`)** ve **uygulama çökmelerini (WER)** de yakalar. Telefonla çektiğin mavi ekran fotoğrafını sürükleyip bırakarak bile okutup ne anlama geldiğini öğrenebilirsin. Arkadaşının `.dmp` veya `.evtx` dosyasını da inceleyebilir, istersen tek tıkla WinDbg `!analyze -v` çalıştırabilirsin. |
| **📋 Sade Olay Günlüğü, Derin XML Teşhis & Güncelleme Kontrolü** | Windows'un anlaşılmaz hata kodlarını **95 hazır çözüm kuralıyla** (anti-cheat, modern oyun/GPU ve depolama hataları dahil) günlük dile çevirir ve önemsiz sistem gürültüsünü gizler. **`Kernel-Power 41`** ve **`WHEA-Logger`** kayıtlarının XML kanıtını açıp *gerçek elektrik kesintisi mi, gizli mavi ekran mı, güç tuşuna basılı tutma mı, hangi PCIe/CPU hattı?* net olarak gösterir. *"Hatalar son Windows güncellemesinden sonra mı başladı?"* sorusunu 72 saatlik karşılaştırmayla cevaplar. |
| **📈 Canlı İzleyici (NVML / PDH), Açılış Süresi, Pil & SSD Ömrü** | **Oyunların anti-cheat sistemini veya antivirüsünü bozan riskli sürücüleri kurmadan** işlemci, RAM ve ekran kartını (**NVIDIA NVML** + **AMD / Intel Windows PDH**) canlı grafiklerle takip edersin. RAM **XMP/EXPO** durumuna, **TPM 2.0 / Secure Boot / VBS / HAGS** ayarlarına, BIOS yaşına, **son açılış süresine (`BIOS POST` dahil), sade açılış yorum şeridine ve en çok yavaşlatan 5 uygulamaya (`Event 100/101`)**, laptop **pil sağlığına (`%`, mWh, döngü)**, uyandıran kaynaklara ve SSD'nin **sıcaklığına, yıpranma yüzdesine (`%`), TBW değerine ve çalışma süresine** tek ekrandan bakarsın. |
| **💾 Saniyeler İçinde "Diskim Neden Doldu?" Analizi** | `NTFS $MFT` motoruyla yüz binlerce dosyayı saniyeler içinde tarayıp **renkli grafik ve etkileşimli alan haritasıyla** en çok yer kaplayan klasörleri ve en büyük 100 dosyayı gösterir. USB bellek/harici disk takıp çıkardığında canlı kartlar anında güncellenir; **Yüklü Uygulamalar** listesi de elinin altındadır. |
| **🛡️ Çekirdek Seviyesi (Ring 0) Mini Güvenlik Denetimi** | Ayrı **Çekirdek (Ring 0)** sekmesinde aktif çalışan **`.sys` sürücülerini** salt-okunur, sürücüsüz ve yönetici izni gerektirmeden denetlersin: **bellek–SCM çapraz görünüm kontrolü**, **çevrimdışı `WinVerifyTrust` + Windows Katalog imza doğrulaması**, **dosya yüklemeden `SHA-256` kopyalama & VirusTotal sorgu linki**, bilgilendirici **BYOVD / LOLDrivers** etiketi ve **`Uyarılar / BYOVD`** filtresi. Şüpheli/imzasız veya kayıtsız modüller en üstte vurgulanır. |
| **📦 Uygulama Merkezi: Toplu Kurulum, Güncelleme & Derin Kaldırıcı** | Tek bir **Uygulama Merkezi** sekmesinde (`Kur • Güncelle • Kaldır`) format sonrası **138 doğrulanmış `winget` uygulaması**, **10 kategori**, **6 hazır profil** (*Temiz Kurulum, Oyuncu, Geliştirici, Öğrenci/Ofis, İçerik Üretici, Sistem Runtime*), canlı `winget` + Registry kurulu tespiti, **format öncesi `.json` yedek/geri yükleme** (Drag & Drop dahil), toplu `winget upgrade`, PowerShell betiği kopyalama ve 6 katmanlı derin kaldırıcı (*Geri Dönüşüm Kutusu + otomatik `.reg` yedeği*) bir arada. |
| **🛠️ Resmi Sürücü Merkezi, Çakışan Programlar & Güvenli Onarım** | Eksik/hatalı aygıtları (`Code 28` / `Code 1`) ve **Hibrit Resmi Sürücü Komuta Merkezi** ile Microsoft imzalı WHQL güncellemelerini (BIOS salt-kontrol), hafif/tam yedeklemeyi ve `.cab`/`.zip` kurulumunu güvenle yönetirsin; arka planda birbirini bozan programları (**çift antivirüs, gerçek oyun overlay'leri, anti-cheat çakışmaları**) yakalar ve güvenli Windows bakım araçlarını (`DISM`, `sfc`, `chkdsk`, bellek testi, pil & uyku raporu) tek panelden çalıştırırsın. |
| **🤖 İsteğe Bağlı 4 Farklı Yapay Zeka Desteği** | **Hiç yapay zeka kurmadan da %100 çalışır!** İstersen sorunlarını senin için yorumlayıp **3 adımlı sade çözüm planı** çıkarması için şu **4 seçenekten** birini bağlayabilirsin:<br>• **Kendi bilgisayarında (ücretsiz & internetsiz):** **Ollama** veya **LM Studio** — verilerin bilgisayarından hiç çıkmaz.<br>• **Bulut yapay zeka (kendi API anahtarınla):** **Google Gemini** veya **OpenRouter** *(ücretsiz modeller dahil)* — seçtiğinde bilgisayar ve kullanıcı adın otomatik gizlenir. |
| **🔒 Gizlilik, Manuel Güncelleme Kontrolü & Raporlar** | **Reklam, üyelik, telemetri veya arka planda gizli bağlantı yok** — istersen sol alttaki **`Güncelleme Kontrol Et`** butonuyla yalnızca tıkladığında GitHub Releases'ten yeni sürüm kontrol edebilirsin. İki taramayı **Karşılaştır** diyerek farkları görebilir, **sistem tepsisinde (`--tray`) nöbetçi** çalıştırabilir ve kişisel bilgilerin gizlendiği **HTML, Markdown, PDF ve `.zip`** raporu oluşturabilirsin. |

> [!NOTE]
> **Sürücü ve Döküm Tarihleri Neden Bazen `2006-06-21`, `1970-01-01` veya Gelecek Bir Tarih Görünebilir?**
> - **`2006-06-21`:** Microsoft'un tüm yerleşik (inbox) Windows sürücülerine kasten verdiği standart tarihtir; üretici (OEM) sürücülerinin her zaman daha yeni sayılıp öncelik kazanması için kullanılır — hata veya bozuk sürücü değildir.
> - **`1970-01-01` (veya `1968-07-18`):** Intel yonga seti (Chipset INF) sürücülerinde bilerek kullanılan yer tutucu tarihlerdir ya da zaman damgası boş olan kayıtlarda görünür.
> - **Anormal geçmiş/gelecek tarihler (BIOS pili & sistem saati):** WhyCrash, tarihleri doğrudan Windows sistem saatinden, Olay Günlüğü'nden ve `.dmp` dosyalarından okur. BIOS/CMOS pili zayıfladığında veya Windows Zaman (`W32Time`) servisi kapalıyken sistem saati kayabilir; bu durumda Windows **Ayarlar → Zaman ve dil → Tarih ve saat → Şimdi eşitle** seçeneğiyle saati eşitlemeniz önerilir.

<details>
<summary><b>🇬🇧 English — What can you do with WhyCrash? (Simple Guide)</b></summary>

<br>

Your PC suddenly restarted, a game froze, a blue screen flashed by, or your SSD mysteriously ran out of space. Instead of hunting through confusing Windows tools or installing five separate utilities, **WhyCrash** puts the answers on **one clean, plain-language screen**:

| Feature | How It Helps You Every Day |
| :--- | :--- |
| **🔵 BSOD, Silent Crashes & Photo Reading** | Instantly see why Windows crashed and which driver or file caused it. Also catches silent **GPU/USB/WHEA resets (`LiveKernelReports`)** and **app crashes (WER)**. Drop in a **phone photo of a blue screen** to read it offline, drag-and-drop someone else's `.dmp` / `.evtx` files, or run optional one-click WinDbg `!analyze -v`. |
| **📋 Plain-English Event Logs, Deep XML & Update Check** | Translates cryptic Windows error codes using **95 built-in troubleshooting rules** (including anti-cheat, modern GPU/game, and NVMe/storage errors) and filters out harmless noise. Unpacks raw **`Kernel-Power 41`** and **`WHEA-Logger`** XML evidence to tell *genuine power loss vs. hidden BSOD vs. forced power button vs. sleep crash* and pinpoint `PCIe BDF` / `APIC ID` / `MCA Bank`. Checks whether errors started within **72 hours of a Windows Update**. |
| **📈 Live Monitor (NVML / PDH), Boot Time, Battery & SSD Health** | Track live CPU, RAM & GPU (**NVIDIA NVML** + **AMD / Intel Windows PDH**) graphs **without installing risky kernel drivers**. Check RAM **XMP/EXPO**, **TPM 2.0 / Secure Boot / VBS / HAGS**, BIOS age, **boot time (incl. `BIOS POST`), plain-language boot breakdown note & top 5 slowdowns (`Event 100/101`)**, laptop **battery health (`%`, mWh, cycles)**, wake sources, and real NVMe **temperature, wear (`%`), total written (`TBW`), spare (`%`), and uptime**. |
| **💾 Fast "What's Filling My Drive?" Analyzer** | Indexes hundreds of thousands of files in seconds (`NTFS $MFT`) with a **category chart, folder tree, interactive space map, and Top 100 largest files**. Includes live USB hot-plug drive cards and a searchable **Installed Apps** list. |
| **🛡️ Kernel-Level (Ring 0) Mini Security Audit** | Dedicated **Kernel (Ring 0)** view audits active **`.sys` drivers** read-only, driverless, and without admin: **memory-vs-SCM cross-view check**, **offline `WinVerifyTrust` + Windows Catalog signature verification**, **lazy `SHA-256` copy & hash-only VirusTotal lookup (no file upload)**, informational **BYOVD / LOLDrivers** badges, and an **`Alerts / BYOVD`** filter. Unregistered, unsigned, or anomalous modules float straight to the top. |
| **📦 App Center: Bulk Install, Updates & Deep Uninstaller** | One unified **App Center** (`Install • Update • Uninstall`) with **138 verified `winget` apps**, **10 categories**, **6 one-click presets** (*Fresh PC, Gaming, Developer, Student & Office, Creator, System Runtimes*), `winget` + Registry installed detection, **pre-format `.json` backup/restore** (incl. Drag & Drop), bulk `winget upgrade`, PowerShell script copy, and the embedded 6-layer Deep Uninstaller (*Recycle Bin + automatic `.reg` backups*). |
| **🛠️ Official Driver Center, Conflicts & Safe Repair** | Spot missing/errored devices (`Code 28` / `Code 1`), install Microsoft-signed WHQL updates safely (BIOS check-only), create essential/full backups, install `.cab`/`.zip` packages with `SUBSYS` mismatch guards, catch real background conflicts (**overlapping overlays, anti-cheat, duplicate antivirus**), and run safe Windows tools (`DISM`, `sfc`, `chkdsk`, memory check, battery & sleep reports). |
| **🤖 Optional AI Support — 4 Choices, Your Rules** | **Works 100% offline with zero AI required!** Whenever you want a friendly **3-step plain-language action plan**, connect any of these **4 options**:<br>• **On your own PC (free & offline):** **Ollama** or **LM Studio** — your data never leaves your computer.<br>• **Cloud AI (bring your own API key):** **Google Gemini** or **OpenRouter** *(including free models)* — PC name and username are automatically hidden when selected. |
| **🔒 Privacy, Manual Update Check & Shareable Reports** | **No ads, no accounts, no telemetry, no background update pings** — click **Check for Updates** only when you want to check GitHub Releases. Compare baseline snapshots, run the quiet **System Tray Sentinel (`--tray`)**, and export anonymized **HTML, Markdown, PDF & `.zip`** reports. |

> [!NOTE]
> **Why do some driver or dump dates show `2006-06-21`, `1970-01-01`, or an unusual date?**
> - **`2006-06-21`:** Microsoft's intentional baseline timestamp for built-in Windows inbox drivers so vendor/OEM drivers always take priority — it does not mean the driver is broken.
> - **`1970-01-01` (or `1968-07-18`):** Placeholder dates commonly used by Intel Chipset INF packages (or records without a timestamp).
> - **Unusual past/future timestamps (CMOS battery & system clock):** WhyCrash reads timestamps directly from Windows Event Logs, `.dmp` files, and the OS clock. If a weak BIOS battery or stopped Windows Time (`W32Time`) service causes clock drift, resync via Windows **Settings → Time & language → Date & time → Sync now**.

</details>

<details>
<summary><b>🇪🇸 Español — ¿Qué puedes hacer con WhyCrash? (Guía sencilla)</b></summary>

<br>

Tu PC se reinició de repente, un juego se congeló, salió una pantalla azul o tu SSD se llenó sin explicación. En lugar de perderte entre menús técnicos o instalar cinco programas distintos, **WhyCrash** te muestra todo en **una sola pantalla y en lenguaje claro**:

| Función | ¿En qué te ayuda en el día a día? |
| :--- | :--- |
| **🔵 Pantalla Azul (BSOD), Fallos Silenciosos y Fotos** | Descubre al instante por qué se cerró Windows y qué controlador o archivo lo provocó. También detecta **reinicios silenciosos de GPU/USB/WHEA (`LiveKernelReports`)** y **cierres de apps (WER)**. Puedes arrastrar una **foto hecha con el móvil** para leerla sin conexión, abrir archivos `.dmp` / `.evtx` de otro PC o ejecutar WinDbg `!analyze -v` opcional. |
| **📋 Registros Claros, XML Profundo y Control de Actualizaciones** | Traduce códigos confusos de Windows con **95 reglas integradas** (incluyendo anti-cheat, juegos/GPU modernos y almacenamiento), oculta ruido irrelevante y analiza el XML de **`Kernel-Power 41`** y **`WHEA-Logger`** para distinguir *corte eléctrico real, BSOD oculto, botón de apagado o fallo de suspensión* e identificar `PCIe BDF` / `APIC ID` / `MCA Bank`. Además revisa si los errores empezaron tras una **actualización de Windows (±72 h)**. |
| **📈 Monitor en Vivo (NVML / PDH), Arranque, Batería y SSD** | Observa gráficas en vivo de CPU, RAM y GPU (**NVIDIA NVML** + **AMD / Intel Windows PDH**) **sin instalar drivers de kernel riesgosos**. Revisa **XMP/EXPO**, **TPM 2.0 / Arranque Seguro / VBS / HAGS**, edad del BIOS, **tiempo de arranque (incl. `BIOS POST`), resumen claro de duración y los 5 mayores retrasos (`Evento 100/101`)**, **salud de batería (`%`, mWh, ciclos)**, orígenes de activación y datos reales NVMe (**temperatura, desgaste `%`, `TBW`, reserva y horas**). |
| **💾 Analizador Rápido "¿Qué ocupa mi disco?"** | Escanea cientos de miles de archivos en segundos (`NTFS $MFT`) con **gráfico circular, árbol de carpetas, mapa visual de espacio y los 100 archivos más grandes**. Incluye tarjetas en vivo con detección USB y lista buscable de **Aplicaciones Instaladas**. |
| **🛡️ Mini Auditoría de Seguridad Kernel (Ring 0)** | La vista dedicada **Kernel (Ring 0)** audita los **drivers `.sys` activos** en solo lectura, sin drivers ni administrador: **cruce memoria vs. SCM**, **firma digital offline `WinVerifyTrust` + Catálogo de Windows**, **copia `SHA-256` y consulta VirusTotal solo por hash (sin subir archivos)**, etiquetas informativas **BYOVD / LOLDrivers** y filtro **`Alertas / BYOVD`**. |
| **📦 Centro de Apps: Instalación Masiva, Actualizaciones y Desinstalador** | Un **Centro de Apps** unificado (`Instalar • Actualizar • Desinstalar`) con **138 apps verificadas de `winget`**, **10 categorías**, **6 paquetes rápidos**, detección de apps instaladas vía `winget` + Registro, **respaldo/restauración `.json` previo al formateo** (con Drag & Drop), actualizaciones masivas (`winget upgrade`), copia de script PowerShell y el Desinstalador Profundo de 6 capas integrado. |
| **🛠️ Centro Oficial de Drivers, Conflictos y Reparación** | Detecta dispositivos sin controlador (`Code 28` / `Code 1`), instala actualizaciones WHQL oficiales (BIOS solo lectura), crea respaldos esenciales/completos, instala paquetes `.cab`/`.zip` con escudo `SUBSYS`, detecta conflictos reales (**overlays, anti-cheat, antivirus duplicados**) y ejecuta herramientas seguras (`DISM`, `sfc`, `chkdsk`, memoria, batería y suspensión). |
| **🤖 IA Opcional — 4 Proveedores, Tú Eliges** | **Funciona al 100% sin IA ni internet.** Si deseas un **plan de acción claro en 3 pasos**, puedes conectar cualquiera de estas **4 opciones**:<br>• **En tu propio PC (gratis y sin internet):** **Ollama** o **LM Studio** — tus datos nunca salen de tu equipo.<br>• **IA en la nube (con tu propia clave API):** **Google Gemini** u **OpenRouter** *(incluye modelos gratuitos)* — oculta automáticamente tu nombre de PC y usuario. |
| **🔒 Privacidad, Comprobación Manual e Informes** | **Sin anuncios, sin cuentas, sin telemetría ni conexiones en segundo plano** — pulsa **Buscar actualizaciones** solo cuando quieras consultar GitHub Releases. Compara escaneos anteriores, usa el **centinela en bandeja (`--tray`)** y exporta informes anónimos en **HTML, Markdown, PDF y `.zip`**. |

> [!NOTE]
> **¿Por qué algunas fechas de controladores o volcados muestran `2006-06-21`, `1970-01-01` o una fecha inusual?**
> - **`2006-06-21`:** Fecha estándar asignada intencionalmente por Microsoft a los controladores integrados de Windows para que los drivers OEM siempre tengan prioridad — no indica un fallo.
> - **`1970-01-01` (o `1968-07-18`):** Fechas de marcador usadas habitualmente por paquetes Intel Chipset INF o registros sin marca de tiempo.
> - **Fechas pasadas/futuras anómalas (pila CMOS y reloj del sistema):** WhyCrash lee las fechas directamente de Windows y de los archivos `.dmp`. Si una pila BIOS agotada o el servicio `W32Time` detenido desincronizan el reloj, sincronízalo en **Configuración → Hora e idioma → Fecha y hora → Sincronizar ahora**.

</details>

<br>

<p align="center">
  <img src="docs/social-preview.png" alt="WhyCrash — Local-First Windows 10/11 Crash, Hardware, NVMe SMART &amp; Disk Space Analyzer" width="100%">
</p>

<table>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış &amp; AI Danışmanı (Koyu) · Overview &amp; AI Advisor (Dark) · Resumen e IA (Oscuro)</strong><br><br>
      <img src="docs/screenshots/overview-dark.png" alt="WhyCrash Overview Dark" width="100%"><br>
      <sub><b>TR:</b> Sağlık Puanı v2, 4 alt kategori, kritik/BSOD sayaçları, ilişkili olay kümeleri ve tüm taramadan 3 adımlı Genel Sistem AI Danışmanı.<br><b>EN:</b> Health Score v2, 4 sub-categories, critical/BSOD counters, correlated incident clusters, and 3-step System AI Advisor.<br><b>ES:</b> Puntuación de salud v2, 4 subcategorías, contadores críticos/BSOD, incidentes correlacionados y Asesor IA con 3 pasos.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış (Açık Tema) · Overview (Light) · Resumen (Claro)</strong><br><br>
      <img src="docs/screenshots/overview-light.png" alt="WhyCrash Overview Light" width="100%"><br>
      <sub><b>TR:</b> Tek tıkla açık tema, yeni Black-Box Sentinel logosu, Canlı İzleme ve anlık EN / TR / ES dil değiştirici.<br><b>EN:</b> One-click light theme, new Black-Box Sentinel logo, Live Watch, and instant EN / TR / ES language switcher.<br><b>ES:</b> Tema claro con un clic, nuevo logo Black-Box Sentinel, monitor en vivo y cambio instantáneo EN / TR / ES.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Olaylar &amp; Tanı Paneli · Events &amp; Inspector · Eventos y Diagnóstico</strong><br><br>
      <img src="docs/screenshots/events-dark.png" alt="WhyCrash Events Inspector" width="100%"><br>
      <sub><b>TR:</b> Gruplanmış olaylar, gürültü filtresi, özel yoksayma, 95 kurallı bilgi bankası, derin XML teşhis, 72 saatlik güncelleme ilişkisi ve akıllı onarım bağlantıları.<br><b>EN:</b> Grouped events, noise filter, custom mute rules, 95-rule KB, deep XML diagnostics, 72h update correlation, and smart repair deep-links.<br><b>ES:</b> Eventos agrupados, filtro de ruido, reglas de silenciado, base de 95 reglas, diagnóstico XML, correlación de 72 h y enlaces de reparación.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>BSOD, LiveKernel &amp; Minidump · BSOD &amp; Minidump Parser · Volcados BSOD y LiveKernel</strong><br><br>
      <img src="docs/screenshots/bsod-minidumps.png" alt="WhyCrash BSOD Minidumps" width="100%"><br>
      <sub><b>TR:</b> <code>MDMP</code>, <code>PAGEDU64</code> ve sessiz <code>LiveKernelReports</code> (<code>[LKR]</code>) analizi, şüpheli sürücü, harici <code>.dmp</code> sürükle-bırak ve WinDbg.<br><b>EN:</b> <code>MDMP</code>, <code>PAGEDU64</code>, and silent <code>LiveKernelReports</code> (<code>[LKR]</code>) parsing, suspected driver, external <code>.dmp</code> drop, and WinDbg.<br><b>ES:</b> Análisis de <code>MDMP</code>, <code>PAGEDU64</code> y <code>LiveKernelReports</code> (<code>[LKR]</code>), controlador sospechoso, <code>.dmp</code> externo y WinDbg.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Windows Güncellemeleri · Windows Updates · Actualizaciones de Windows</strong><br><br>
      <img src="docs/screenshots/updates-dark.png" alt="WhyCrash Windows Updates" width="100%"><br>
      <sub><b>TR:</b> Güvenlik / Sürücü / Normal / İsteğe Bağlı filtreleri, bekleyen güncellemeler ve her güncelleme için 72 saat öncesi/sonrası hata etkisi.<br><b>EN:</b> Security / Driver / Normal / Optional filters, pending updates check, and 72-hour before/after error impact analysis.<br><b>ES:</b> Filtros por categoría, actualizaciones pendientes y análisis de impacto de errores 72 h antes y después.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Sürücüler &amp; GPU · Drivers &amp; GPU · Controladores y GPU</strong><br><br>
      <img src="docs/screenshots/drivers-dark.png" alt="WhyCrash Drivers and GPU" width="100%"><br>
      <sub><b>TR:</b> NVIDIA / Intel / AMD ekran kartı kartları (sürüm yaşı, TDR geçmişi, resmi indirme bağlantısı) ve aranabilir PnP sürücü sağlığı.<br><b>EN:</b> NVIDIA / Intel / AMD GPU cards (driver age, TDR history, official download link) and searchable PnP driver health.<br><b>ES:</b> Tarjetas GPU NVIDIA / Intel / AMD (edad, historial TDR, enlace oficial) e inventario buscable de controladores PnP.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Canlı İzleyici, Donanım &amp; NVMe SMART · Telemetry, Hardware &amp; SMART · Telemetría y SMART</strong><br><br>
      <img src="docs/screenshots/hardware-smart-health.png" alt="WhyCrash Hardware Profile and Disk SMART Health" width="100%"><br>
      <sub><b>TR:</b> Sürücüsüz canlı CPU/RAM/NVIDIA GPU grafikleri, RAM XMP/EXPO, TPM/Secure Boot/VBS/HAGS rozetleri, <code>Written</code> (TBW) sütunu ve seçili disk SMART detay şeridi.<br><b>EN:</b> Driverless live CPU/RAM/NVIDIA GPU sparklines, RAM XMP/EXPO, TPM/Secure Boot/VBS/HAGS badges, <code>Written</code> (TBW) column, and selected-disk SMART detail bar.<br><b>ES:</b> Gráficas en vivo sin drivers (CPU/RAM/GPU NVIDIA), RAM XMP/EXPO, insignias de seguridad, columna <code>Escrito</code> (TBW) y barra de detalle SMART.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Güvenli Teşhis &amp; Onarım Araç Kutusu · Safe Repair Toolbox · Herramientas Seguras</strong><br><br>
      <img src="docs/screenshots/repair-toolbox.png" alt="WhyCrash Safe Diagnostic and Repair Toolbox" width="100%"><br>
      <sub><b>TR:</b> Salt-okunur ve onaylı onarım araçları (<code>DISM</code>, <code>sfc</code>, <code>chkdsk</code>, <code>sleepstudy</code>, <code>batteryreport</code>, <code>mdsched</code>) ve canlı konsol çıktısı.<br><b>EN:</b> Read-only and confirmed repair tools (<code>DISM</code>, <code>sfc</code>, <code>chkdsk</code>, <code>sleepstudy</code>, <code>batteryreport</code>, <code>mdsched</code>) with live console output.<br><b>ES:</b> Herramientas de solo lectura y reparación confirmada (<code>DISM</code>, <code>sfc</code>, <code>chkdsk</code>, etc.) con consola en vivo.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Depolama — Özet &amp; Kategori Grafiği · Storage Summary · Resumen de Almacenamiento</strong><br><br>
      <img src="docs/screenshots/storage-summary.png" alt="WhyCrash Storage Summary and Donut Chart" width="100%"><br>
      <sub><b>TR:</b> USB tak-çıkar algılamalı canlı sürücü kartları, 9 kategorili halka grafik, anında Windows/sistem dosyası filtresi ve en büyük klasörler.<br><b>EN:</b> Live drive cards with USB hot-plug alerts, 9-category donut chart, instant Windows/system file toggle, and largest folders.<br><b>ES:</b> Tarjetas de unidades en vivo con detección USB, gráfico circular de 9 categorías, filtro del sistema y carpetas más grandes.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Depolama — NTFS $MFT Ağaç &amp; Alan Haritası · Folder Tree &amp; Space Map · Árbol y Mapa de Espacio</strong><br><br>
      <img src="docs/screenshots/storage-space-map.png" alt="WhyCrash NTFS MFT Folder Tree and Space Map" width="100%"><br>
      <sub><b>TR:</b> Salt-okunur <code>NTFS $MFT</code> tarayıcıyla saniyeler içinde klasör ağacı, satır içi <code>%</code> çubukları ve etkileşimli renkli alan haritası.<br><b>EN:</b> Read-only <code>NTFS $MFT</code> indexing into a lazy folder tree with inline <code>%</code> bars and an interactive squarified space map.<br><b>ES:</b> Escaneo <code>NTFS $MFT</code> de solo lectura con árbol de carpetas, barras <code>%</code> y mapa interactivo de espacio.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Yapay Zeka Sağlayıcı Ayarları · AI Provider Settings · Proveedores de IA</strong><br><br>
      <img src="docs/screenshots/ai-provider-settings.png" alt="WhyCrash AI Provider Settings (Ollama, LM Studio, OpenRouter, Gemini)" width="100%"><br>
      <sub><b>TR:</b> Tek menüden yerel (<b>Ollama</b>, <b>LM Studio</b>) veya isteğe bağlı bulut (<b>OpenRouter</b>, <b>Gemini API</b>) bağlantısı, önerilen modeller ve otomatik anonimleştirme.<br><b>EN:</b> Switch seamlessly between local (<b>Ollama</b>, <b>LM Studio</b>) and optional BYOK cloud (<b>OpenRouter</b>, <b>Gemini API</b>) with recommended models and auto-anonymization.<br><b>ES:</b> Cambia fácilmente entre IA local (<b>Ollama</b>, <b>LM Studio</b>) y opcional en la nube (<b>OpenRouter</b>, <b>Gemini API</b>) con modelos sugeridos y anonimización automática.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Tarama Karşılaştırması (Ne Değişti?) · Scan Comparison (Diff) · Comparación de Escaneos</strong><br><br>
      <img src="docs/screenshots/scan-comparison-diff.png" alt="WhyCrash Baseline Snapshot and Diff" width="100%"><br>
      <sub><b>TR:</b> Referans taramayla sağlık puanı, 4 alt kategori, yeni/çözülen olay kümeleri, yeni dökümler ve Windows güncelleme farkları.<br><b>EN:</b> Compare against a baseline snapshot for health score, sub-categories, new/resolved incidents, dumps, and update changes.<br><b>ES:</b> Compara con una captura base los cambios de salud, subcategorías, incidentes, volcados y actualizaciones.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Çekirdek (Ring 0) Mini Güvenlik Denetimi · Kernel (Ring 0) Audit · Auditoría Kernel (Ring 0)</strong><br><br>
      <img src="docs/screenshots/kernel-ring0.png" alt="WhyCrash Kernel Ring 0 Mini Security Audit" width="100%"><br>
      <sub><b>TR:</b> 4 katmanlı sürücüsüz denetim: bellek–SCM çapraz kontrol, çevrimdışı imza doğrulaması, <code>SHA-256</code> / VirusTotal hash sorgusu ve BYOVD rozeti.<br><b>EN:</b> 4-layer driverless audit: cross-view memory vs. SCM check, offline signature verification, hash-only <code>SHA-256</code> / VirusTotal lookup, and BYOVD badges.<br><b>ES:</b> Auditoría sin drivers de 4 capas: cruce memoria vs. SCM, firma offline, consulta VirusTotal solo por hash <code>SHA-256</code> e insignia BYOVD.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Uygulama Merkezi (Kur • Güncelle • Kaldır) · App Center · Centro de Apps</strong><br><br>
      <img src="docs/screenshots/app-center-dark.png" alt="WhyCrash App Center (Bulk Install, Update &amp; Deep Uninstaller)" width="100%"><br>
      <sub><b>TR:</b> 138 doğrulanmış <code>winget</code> uygulaması, 6 hazır profil, canlı kurulu tespiti (winget + Registry), format öncesi <code>.json</code> yedek/geri yükleme, toplu güncelleme ve gömülü derin kaldırıcı.<br><b>EN:</b> 138 verified <code>winget</code> apps, 6 presets, live installed detection (winget + Registry), pre-format <code>.json</code> backup/restore, bulk updates, and embedded deep uninstaller.<br><b>ES:</b> 138 apps verificadas de <code>winget</code>, 6 paquetes rápidos, detección en vivo, respaldo/restauración <code>.json</code>, actualizaciones masivas y desinstalador profundo.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Ağ / Lag Radarı, LatencyMon-Lite &amp; Kara Kutu · Network Radar &amp; Black Box · Radar de Red y Caja Negra</strong><br><br>
      <img src="docs/screenshots/network-stutter-blackbox.png" alt="WhyCrash Network/Lag Culprit Radar, Stutter Monitor &amp; Black Box" width="100%"><br>
      <sub><b>TR:</b> Çift hatlı canlı ping (modem vs. <code>1.1.1.1</code>), EEE/Modern Standby/ASPM, sürücüsüz DPC/Interrupt/Timer, RAM/MPO/TDR ve 60 sn Kara Kutu.<br><b>EN:</b> Dual-line live ping (gateway vs. <code>1.1.1.1</code>), EEE/Modern Standby/ASPM, driverless DPC/Interrupt/Timer, RAM/MPO/TDR &amp; 60s Black Box.<br><b>ES:</b> Ping de doble línea (puerta de enlace vs. <code>1.1.1.1</code>), EEE/Modern Standby/ASPM, DPC/Interrupciones/Timer, RAM/MPO/TDR y Caja Negra de 60 s.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Birleşik Çökme Zaman Çizelgesi · Unified Crash Timeline · Línea de Tiempo Unificada</strong><br><br>
      <img src="docs/screenshots/overview-timeline-dark.png" alt="WhyCrash Unified Crash Timeline" width="100%"><br>
      <sub><b>TR:</b> Güncellemeler, sürücüler, BSOD, <code>LiveKernelReports</code>, WHEA ve ağ kopmalarını 7g/30g çift şeritte birleştirip 48 sa. neden-sonuç ilişkisi çıkarır.<br><b>EN:</b> Merges updates, drivers, BSODs, <code>LiveKernelReports</code>, WHEA &amp; network resets into a 7d/30d dual-lane chart with 48h causality hints.<br><b>ES:</b> Une actualizaciones, drivers, BSOD, <code>LiveKernelReports</code>, WHEA y reinicios de red en 7d/30d con pistas de causalidad de 48 h.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>PC Sağlık Sertifikası (PNG / PDF) · PC Health Certificate · Certificado de Salud del PC</strong><br><br>
      <img src="docs/screenshots/health-certificate.png" alt="WhyCrash Anonymized PC Health Certificate" width="100%"><br>
      <sub><b>TR:</b> Anonimleştirilmiş tek sayfalık ekspertiz kartı: Sağlık puanı, <b>Sistem Güvenliği 5/5</b>, Dual-Channel/XMP, SMART/TBW ve 30g sayaçlar.<br><b>EN:</b> Anonymized single-page report card: Health Score, <b>System Security 5/5</b>, Dual-Channel/XMP, SMART/TBW &amp; 30d stability counters.<br><b>ES:</b> Tarjeta anónima de una página: puntuación, <b>Seguridad del Sistema 5/5</b>, Dual-Channel/XMP, SMART/TBW y contadores de 30 d.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Uygulama İçi Rehber (EN / TR / ES) · In-App Guide · Guía Integrada</strong><br><br>
      <img src="docs/screenshots/guide-dialog.png" alt="WhyCrash Trilingual In-App Guide Dialog" width="100%"><br>
      <sub><b>TR:</b> Aranabilir, 6 kategorili ve 20 konulu sade sözlük — TPM, Secure Boot, VBS, DPC, MPO, S0/S3 ve tüm WhyCrash özellikleri.<br><b>EN:</b> Searchable 6-category, 20-topic plain-language glossary covering TPM, Secure Boot, VBS, DPC, MPO, S0/S3 &amp; all WhyCrash features.<br><b>ES:</b> Glosario buscable de 6 categorías y 20 temas: TPM, Arranque Seguro, VBS, DPC, MPO, S0/S3 y funciones de WhyCrash.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Kalıntı Önizleme &amp; Güvenli Temizlik · Leftover Review Modal · Revisión de Restos</strong><br><br>
      <img src="docs/screenshots/uninstaller-leftovers.png" alt="WhyCrash Leftover Review Dialog" width="100%"><br>
      <sub><b>TR:</b> 6 katmanlı kategorili ağaç önizleme: kaldırılmış Steam/Epic oyunları, <code>My Games</code> dikkat uyarısı (işaretsiz), Geri Dönüşüm Kutusu ve otomatik <code>.reg</code> yedeği.<br><b>EN:</b> 6-layer grouped review modal: uninstalled Steam/Epic folders, unchecked <code>My Games</code> caution, Recycle Bin safety, and automatic <code>.reg</code> backup.<br><b>ES:</b> Vista agrupada de 6 capas: juegos Steam/Epic desinstalados, aviso en <code>My Games</code> desmarcado, Papelera y copia automática <code>.reg</code>.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>BSOD Fotoğraf Analizörü · BSOD Photo Analyzer · Analizador de Fotos BSOD</strong><br><br>
      <img src="docs/screenshots/bsod-photo-analyzer.png" alt="WhyCrash BSOD Photo Analyzer" width="100%"><br>
      <sub><b>TR:</b> Yerel Windows OCR ile mavi ekran fotoğrafından Stop Code ve sürücü okuma, düzenlenebilir KB eşleştirme ve isteğe bağlı Vision YZ.<br><b>EN:</b> Local Windows OCR reads Stop Code &amp; driver from BSOD photos with editable KB re-matching and optional Vision AI.<br><b>ES:</b> Windows OCR local lee el código y controlador desde fotos BSOD con edición manual e IA de visión opcional.</sub>
    </td>
  </tr>
</table>

---

<a id="turkce"></a>
## 🇹🇷 Türkçe

Bilgisayar kendi kendine kapanınca ya da mavi ekran verince Olay Görüntüleyici'de `Kernel-Power 41`, `0x00000116`, `BugCheck 1001` gibi karmaşık kayıtlar arasında kaybolmak yerine bunları tek ekranda, anlaşılır bir dille görmek için yazdım.

WhyCrash varsayılan olarak tamamen kendi bilgisayarında çalışır; dışarıya veya herhangi bir telemetri sunucusuna veri göndermez. Bulut YZ (OpenRouter / Gemini) özelliği ise tamamen isteğe bağlıdır ve yalnızca kendi API anahtarını girersen çalışır.

### 🚀 v2.0.0 Büyük Güncelleme — Ağ Radarı, LatencyMon-Lite, Kara Kutu, Zaman Çizelgesi, Sağlık Sertifikası, Rehber & Hızlı/Duyarlı Arayüz

- **🌐 Ağ / Lag Suçlusu Radarı & Güç Yönetimi:** Aktif adaptör hızı, ağ geçidi, **EEE** ve güç tasarrufu bayrakları, 7/30 günlük **`Event 27 / 5002 / 5005 / 10400`** kopmaları; sıfır alt süreçli **`IcmpSendEcho` çift hatlı canlı ping** (modem vs. `1.1.1.1`, jitter/kayıp % ve yerel ağ vs. ISS teşhisi); **Modern Standby (`S0`) vs. `S3`**, aktif güç planı, **PCIe ASPM** ve **USB Selective Suspend**.
- **⚡ Sürücüsüz LatencyMon-Lite & Oyun Kararlılığı:** Çekirdek sürücüsü kurmadan PDH **`% DPC Time`**, **`% Interrupt Time`**, **Hard Page Faults/sn**, **`NtQueryTimerResolution` (`ms`)** ve anlık tepe süreç; RAM kanal modu (**Tek/Çift Kanal**), **MPO**, **GPU TDR (`TdrDelay`)**, **Resizable BAR** ve **`Event 37`** termal kısma kontrolü.
- **🖤 60 Saniyelik Kara Kutu & Uygulama Çökme Modül Dedektifi:** Sıfır disk yazılı 60 sn halka tampon (kritik olayda otomatik dondurma + manuel **Kayıt Dondur**); `nvwgf2umx.dll`, `vcruntime140.dll`, `d3d11.dll`, `vgk.sys`, `0xc0000005` vb. modül analizi ve doğrudan **Uygulama Merkezi** düzeltme bağlantısı.
- **📈 Birleşik Çökme Zaman Çizelgesi & 🏅 PC Sağlık Sertifikası (PNG / PDF):** Windows Güncellemeleri, sürücüler, BSOD, `LiveKernelReports`, WHEA, WER ve ağ kopmalarını **7g/30g çift şeritte** birleştirip 48 sa. neden-sonuç ilişkisi çıkarır. Tek tıkla anonimleştirilmiş **PC Sağlık Sertifikası (PNG / PDF)** dışa aktarır.
- **❓ Trilingual Uygulama İçi Rehber & 🔔 Akıllı Tray Sentinel:** Sol menüden **`? Rehber — Ne Nedir?`** (20 konu, aranabilir, EN/TR/ES); sistem tepsisinde **`WHEA` → Olaylar**, **`LKR/GPU TDR` → BSOD**, **`SMART` (>=60 °C) → Donanım** doğrudan bildirim geçişleri.
- **🛡️ Nötr `Sistem Güvenliği: 5/5` Adlandırması:** Güvenlik satırı ve sertifika rozetleri **`Sistem Güvenliği:` / `Güvenlik: 5/5 Tam`** olarak sadeleştirildi (FACEIT AC / Vanguard bilgisi yalnızca tooltip içinde).
- **⚡ 53× Hızlı Uygulama Merkezi & Dizüstü Küçük Ekran Desteği:** Uygulama Merkezi geçişi `~1.715 ms` → **`~20–32 ms`**; yeni **`FlowLayout`**, `860×540` min pencere ve duyarlı sol menü (`224/256 px`) ile **`1280×720` / `1366×768` (%125–%150 DPI)** ekranlarda sıfır taşma (`210/210` test).

### 🛠️ v1.9.1 Güncelleme — Dayanıklı `winget` Kuyruğu, Normal Kullanıcı Rehberi & Otomatik Retry

- **VPN / Ağ Paketleri Otomatik En Sonda:** `Cloudflare.Warp`, `Tailscale`, `WireGuard`, `OpenVPN Connect`, `Proton VPN`, `Mullvad VPN` gibi bağlantıyı anlık kesen paketler kuyruğun en sonunda çalışır.
- **`--source winget`, Exit `3010`/`1641` & Geçici DNS Retry:** Gereksiz `msstore` hatalarını önler, `3010`/`1641` kodlarını **`Tamamlandı (Yeniden başlatma)`** olarak işaretler, `0x80072ee7`/`12007` ağ hatasında 5 sn bekleyip 1 kez otomatik tekrar dener ve WinHTTP Türkçe mojibake satırlarını düzeltir.
- **`Normal Kullanıcı Gerekli` Rehberi & Komut Kopyalama:** Admin bağlamında reddedilen kullanıcı kapsamlı paketler (`uv`, `MinGit` vb.) için adım adım açıklama şeridi ve **`Normal Kullanıcı Komutunu Kopyala`** butonu eklendi.
- **Satır Log Filtreleme & `Hatalıları Tekrar Dene`:** Herhangi bir satıra tıklayıp o paketin çıktısını görüntüleme ve başarısız paketleri tek tıkla yeniden deneme (`171/171` test).

### 🎉 v1.9.0 Büyük Güncelleme — Uygulama Merkezi (Kur • Güncelle • Kaldır)

- **Format Sonrası Toplu Kurulum (`Kur`):** 10 kategori ve 6 hazır profil (*Temiz Kurulum, Oyuncu, Geliştirici, Öğrenci / Ofis, İçerik Üretici, Sistem Runtime*) ile yerel `winget` kataloğu üzerinden doğrulanmış **138 resmi uygulama**; canlı `winget search` ile katalog dışı uygulama arama, iptal edilebilir sessiz kurulum kuyruğu (`AppQueueDialog`) ve PowerShell betiği kopyalama.
- **Format Öncesi Profil Yedekleme & Geri Yükleme (`.json`):** Kurulu PC uygulamalarını kişisel veri içermeden (kullanıcı adı/hostname/yerel yol yok) `.json` olarak yedekleyin; formattan sonra dosyayı WhyCrash üzerine sürükleyip bırakarak hepsini tek seferde geri yükleyin (standart Microsoft `winget export` JSON formatıyla da uyumludur).
- **Toplu Güncelleme (`Güncelle`) & Gömülü Derin Kaldırıcı (`Kaldır`):** `winget upgrade` ile toplu güncelleme ve mevcut 6 katmanlı `UninstallerTabWidget` aynı **Uygulama Merkezi** sekmesi altında birleştirildi (`Storage → Kurulu Uygulamalar` bağlantısı korundu).
- **Gelişmiş Kurulu Uygulama Tespiti:** `.EXE`/`.MSI` ve dil ekli paket kimlikleri (örn. `Mozilla.Thunderbird.tr`) otomatik eşleşir; `winget` dışında kalan uygulamalar (örn. Chrome Web App olarak kurulu `Google Drive`) için sürüm-korumalı Registry fallback eklendi.
- **Tema & Görsel İyileştirmeler:** Koyu/açık tema için `QListWidget` ve özel beyaz tikli checkbox stilleri eklendi; gizli sekmeleri lazy güncelleyen tema geçişi optimizasyonuyla arayüz donması giderildi (`170/170` test).

### 🚀 v1.8.2 Güncelleme — En Yeni Resmi Sürücü Linkleri, Uygulama İçi Catalog, Pasif Ses Filtresi & Paralel Tarama

- **En Yeniye Sıralı Microsoft Catalog & Resmi Üretici/OEM Linkleri:** Catalog aramaları artık doğrudan en yeniden eskiye sıralı (`scol=DateComputed&sdir=desc`) açılır; sürücü detay panelinde aygıta özel **Resmi Üretici** ve **OEM Destek** butonları sunulur (Intel model bazlı arama, Realtek seste OEM önceliği, AMD/NVIDIA/Samsung/WD/Crucial/Logitech/Razer/Corsair/SteelSeries ve OEM dağıtımlı MediaTek/Qualcomm/Broadcom).
- **Uygulama İçi Microsoft Catalog Tarayıcı (`CatalogLookupDialog`):** `SUBSYS` tam eşleşme + otomatik genel çip fallback, kurulu sürücü sürüm/tarih karşılaştırması (**`Daha Yeni` / `Aynı` / `Daha Eski` / `Firmware (Engelli)`**) ve güvenli `.cab` indirme/kurma.
- **WUA Eski Sürüm Koruması:** Kurulu sürücüden daha eski olan bekleyen Windows Update sürücüleri **`(Mevcuttan eski)`** olarak işaretlenir ve varsayılan olarak işaretsiz bırakılır.
- **Pasif Ses & Devre Dışı GPU/Aygıt Filtresi (Derin CIM):** Aktif `AudioEndpoint`, `Availability`, `CurrentHorizontalResolution`, `Present` ve `Kod 22/24/45` verileriyle boş yardımcı ses sürücüleri (`AMD High Definition Audio` vb.) ve monitörsüz ikincil iGPU'lar artık gereksiz uyarı üretmiyor; **`Pasif ses & devre dışıları gizle`** filtresi eklendi ve rapor/AI çıktısına senkronlandı.
- **Paralel Hızlı Tarama & Forum/Discord Özeti:** `FullScanWorker` bağımsız taramaları `ThreadPoolExecutor` ile paralel çalıştırır; Dışa Aktar menüsüne tek tıkla anonimleştirilmiş **Forum / Discord Özeti Kopyala** eklendi (`161/161` test).

### 🛠️ v1.8.1 Mini Güncelleme — Küçük Pencere & Kaydırılabilir Sol Menü Düzeltmesi

> **Neyi düzelttim?** `v1.8.0`'da 9. sekme (**Program Kaldır**) eklendikten sonra pencereyi küçük boyuta (`1040×690` civarı) çektiğinde sol menüdeki butonlar dikeyde eziliyor, `Genel Bakış` sayfasındaki bazı kartlar ve **AI Danışmanı** başlığı da sağdan kesiliyordu.

- **Kaydırılabilir Sol Menü:** `GEZİNTİ` ve `ARAÇLAR VE MODLAR` bölümü çerçevesiz `QScrollArea` içine alındı; tüm butonlara minimum yükseklik (`34 px`) tanımlandı. Üst logo ile alt tema/dil/güncelleme bölümü sabit kalır, hiçbir buton ezilmez.
- **Esnek `Genel Bakış` Düzeni:** KPI kartları, kategori sağlık çubukları, ilişkili olay kümeleri ve **Genel Sistem AI Danışmanı** açıklaması küçük pencerelerde (`1040×690`) yatay taşma veya kesilme olmadan otomatik sığar.
- **AV-Dostu PowerShell Temizliği (Yanlış Pozitif Önleme):** Kaspersky / Windows Defender davranış kalkanlarının WUA sürücü güncellemesi ve OCR sırasında yanlış alarm üretmesini azaltmak için tüm PowerShell çağrılarından gereksiz **`-ExecutionPolicy Bypass`** ve Base64 **`-EncodedCommand`** bayrakları kaldırıldı (`149/149` test + statik gerileme koruması).

### 🎉 v1.8.0 Büyük Güncelleme — Sürücüsüz Ring 0 Mini Güvenlik Denetimi & Derin Program Kaldırıcı

> **Selam! Bu büyük güncellemeyi neden hazırladım?** WhyCrash'i kendi bilgisayarımda kullanırken iki büyük ihtiyaç çok net ortaya çıktı: 1) *"Çekirdekte çalışan `.sys` sürücüler gerçekten Windows'a kayıtlı ve dijital imzalı mı, yoksa gizlenmiş bir şey mi var?"* 2) *"Eskiden kaldırdığım oyun/programların arkasında bıraktığı gigabaytlarca kalıntıyı, kırık kısayolu ve ölü güvenlik duvarı/regedit kaydını Windows'a hiç zarar vermeden nasıl temizlerim?"* **v1.8.0**'da ikisini de sıfır çekirdek sürücüsü, sıfır `shell=True` ve tam geri alınabilir güvenlikle ekledim.

- **4 Katmanlı Sürücüsüz Ring 0 Mini Güvenlik Denetimi:**
  - **Katman 1 — Çapraz Görünüm (Cross-View) + Sahte Microsoft Koruması:** `psapi.EnumDeviceDrivers` ile bellekte yüklü modüller aktif SCM servis listesiyle karşılaştırılır (`dump_*.sys` klonları hariç). PE `CompanyName` alanı taklit edilebildiği için, kayıtsız modüllerde **`Microsoft Corporation`** yazsa bile yalnızca `System32` içinde, diskte mevcut ve **`signed`** olanlar gizlenir; diğerleri en üstte **`Kayıtsız Modül`** olarak yakalanır.
  - **Katman 2 — Çevrimdışı İmza Doğrulaması (`WinVerifyTrust` + Katalog):** 3. parti sürücüler internete çıkmadan önce gömülü Authenticode imzasıyla, ardından `SHA256`/`SHA1` Windows Katalog fallback'iyle doğrulanır (`Geçerli` / `İmzasız` / `Geçersiz`).
  - **Katman 3 — İsteğe Bağlı `SHA-256` & VirusTotal Sorgusu:** Seçili sürücü için yalnızca tıkladığında `SHA-256` özeti hesaplanır, panoya kopyalanır veya **dosya yüklemeden** doğrudan `virustotal.com/gui/file/<sha256>` sayfası açılır (Demo Modu'nda güvenli şekilde devre dışı).
  - **Katman 4 — Bilgilendirici BYOVD / LOLDrivers Etiketi:** `RTCore64.sys`, `WinRing0x64.sys` gibi düşük seviyeli meşru araç sürücüleri yanlış *"virüs!"* alarmı üretmeden bilgilendirici **BYOVD** rozetiyle işaretlenir.
- **Yenilenen `Çekirdek (Ring 0)` Sekmesi:** Üstte **5 KPI kartı**, **7 sütunlu tablo** (**`İmza`** sütunu dahil), **`Uyarılar / BYOVD`** filtresi ve alt çubuk/sağ tıkta **`SHA-256 Kopyala`** ile **`VirusTotal`** işlemleri.
- **Açılış Süresi Dinamik Yorum Şeridi:** Donanım & Araçlar sekmesinde `BIOS POST` + `Windows Ana` + `Açılış Sonrası` aşamalarını yorumlayan sade açıklama kutusu (**EN / TR / ES**).
- **Yeni 9. Kategori — `Program Kaldır` (Derin Kaldırıcı & Hayalet Kalıntı Temizleyici):**
  - **Win32 / MSI / Store + Oyun Başlatıcıları:** Denetim Masası ve güvenli Store uygulamalarını listeler; **`Steam`**, **`Epic`**, **`Riot`**, **`EA`**, **`Ubisoft`**, **`GOG`**, **`Battle.net`** oyunlarını ve Chrome/Edge/Brave **`Web Uygulamalarını`** ayrı etiketleyip **`Oyunlar`** filtresiyle sunar.
  - **6 Katmanlı Kalıntı Taraması:** Resmi kaldırıcı *(opsiyonel Sistem Geri Yükleme Noktası ile)* sonrası `InstallLocation` + `AppData`/`LocalLow`/`ProgramData`/`Temp`, Registry (`Uninstall`, `Software\<App>`, `MuiCache`, `AppCompatFlags`), kırık `.lnk` kısayollar, Başlangıç (`Run`/`RunOnce`), Güvenlik Duvarı kuralları, Zamanlanmış Görevler ve yetim servisler taranır.
  - **Hayalet / Yetim Modu, Genel Kalıntı Keşfi & İsimle Arama:** Bağlı sabit disklerde doğrulanmış ölü işaretçileri (`HAYALET` / kırık kısayol / eski firewall kuralları), Steam (`libraryfolders.vdf` + `appmanifest_*.acf`) ve Epic (`.item`) çapraz kontrolüyle unutulmuş oyun klasörlerini ve eşleşmeyen `Program Files`/`AppData`/`HKCU\Software` adaylarını tek tıkla çıkarır; isim hatırlıyorsan **`Kaldırılmış Uygulama / Oyun Ara...`** ile özel tarama yapabilirsin.
  - **Depolama Deep-Link & Tam Çevrilmiş Önizleme:** `Depolama & Uygulamalar → Yüklü Uygulamalar` listesinden tek tıkla **`Kaldırıcıda Aç`**; **`Kalıntıları İncele`** ekranında güven renkli rozetler, **`İptal`** ve **EN / TR / ES** çevrilmiş `Neden` sütunu.

**Alınan Güvenlik Önlemleri:**
- **Sıfır Çekirdek Sürücüsü & Sıfır `shell=True`:** Anti-cheat ve antivirüslerle çakışan `WinRing0` vb. sürücüler kullanılmaz; hiçbir kaldırma/tarama/yedekleme komutu `shell=True` ile çalıştırılmaz.
- **Kriptografik Microsoft-Spoofing Koruması & Yüklemesiz VirusTotal:** Kayıtsız Ring 0 modüllerinde PE `CompanyName` bilgisine körü körüne güvenilmez; VirusTotal yalnızca `SHA-256` özetini tarayıcıda açar, dosya yüklemez.
- **Çift Kilitli Blok Listeleri:** `Windows`, `System32`, `DriverStore`, `Users\<herhangi>\AppData\*`, `steamapps\common`, `SoftwareDistribution`, `RUXIM`, `ODBC`, `QtProject`, `HKLM\SYSTEM`, `HKLM\SOFTWARE\Microsoft` ve allowlist dışı Registry değerleri hem **tarama** hem **silme öncesinde** engellenir.
- **Geri Alınabilir Temizlik:** Dosya/klasör/kısayollar kalıcı silinmez, **Windows Geri Dönüşüm Kutusu'na (`FOF_ALLOWUNDO`)** taşınır; Registry kayıtları silinmeden önce otomatik **UTF-16-LE `.reg` yedeğine** (`%LOCALAPPDATA%\WhyCrash\uninstall_backups`) alınır.
- **Akıllı Koruma Kalkanları:** **Kardeş Uygulama Kalkanı** (aynı yayıncının başka uygulaması varsa yayıncı köküne dokunmaz), **kısa/jenerik isim koruması** (`< 4` karakter), **bağlı sabit disk kontrolü (`DRIVE_FIXED` — çıkarılmış USB'leri hayalet saymaz)**, **`exit_code != 0` / İptal uyarısı**, `Visual C++`/`.NET`/GPU/**`Microsoft Edge`**/`EdgeWebView2`/yerleşik Store uzantıları için **`KORUMALI`** etiketi ve `Documents`/`My Games`/`Saved Games` ile tüm **Genel Kalıntı Keşfi** adaylarının **varsayılan işaretsiz** gelmesi.

### 🛠️ v1.7.2 Mini Güncelleme — BIOS POST Süresi (`FwPOSTTime`)

> **Neyi neden ekledim?** Görev Yöneticisi'ndeki *Son BIOS zamanı* (ör. `9.0 sn`) ile WhyCrash'te görünen *Son Açılış Süresi* (ör. `100.3 sn`) farklı aşamaları ölçtüğü için kafa karışıklığı yaratabiliyordu. Bu mini güncellemede **`BIOS POST`** süresini doğrudan Windows'tan okuyup aynı satıra ekledim.

- **Salt-Okunur `BIOS POST` Süresi (`FwPOSTTime`) & Temiz Rozet Şeridi:** `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\FwPOSTTime` değeri yönetici izni gerektirmeden (`winreg`) okunur ve 3 renkli rozetle (**`BIOS POST (Donanım)` · `Windows Ana` · `Açılış Sonrası (Uygulamalar)`**) tek bakışta gösterilir — *hover* tooltip karmaşası yoktur.
- **Legacy / Eski BIOS Güvenliği:** `FwPOSTTime` anahtarı olmayan eski sistemlerde veya sanal makinelerde hata vermeden temizce gizlenir.

### 🎉 v1.7.1'da Neler Yeni? — Derin XML Teşhis, Çekirdek (Ring 0) İzleyici & 95 Kurallı Bilgi Bankası

> **Neyi neden yaptım?** Gerçek sistemlerde yapılan denemelerde *"Kernel-Power 41 çıktı ama elektrik mi kesildi yoksa gizli mavi ekran mı verdi?"*, *"AMD/Intel GPU'da canlı grafik neden boş?"* ve *"Çekirdek (Ring 0) tarafında hangi 3. parti sürücüler çalışıyor?"* soruları hep öne çıkıyordu. Bu sürümde hem **teşhis doğruluğunu** hem de **görünürlüğü** bir üst seviyeye taşıdım — tamamen sürücüsüz ve sıfır arka plan telemetrisiyle.

- **Derin XML Teşhis (`Kernel-Power 41` & `WHEA-Logger`):** Olaylar sekmesindeki **Kesin XML Kanıtı** kutusu ham `<EventData>` alanlarını okuyup `Kernel-Power 41` için 4 durumu (**gizli mavi ekran**, **güç tuşuna basılı tutma**, **uyku çökmesi**, **gerçek elektrik kesintisi**), `WHEA-Logger` için de `APIC ID`, `MCA Bank` ve `PCIe BDF` hattını ` · ` ayırıcılı okunabilir chiplerle gösterir.
- **Yeni 8. Kategori — `Çekirdek (Ring 0)` İzleyici:** Sol menüde bağımsız, salt-okunur ve yönetici izni gerektirmeyen aktif `.sys` çekirdek sürücü sayfası (`advapi32` + `winreg` + `version.dll`). Üstte **4 KPI kartı**, kategori filtresi, **`Microsoft Windows sürücülerini gizle`** *(boş `ImagePath` için otomatik `System32\drivers\<servis>.sys` çözümlemesi ve 23 çekirdek Windows servis filtresiyle)*, 30+ donanım üreticisi için otomatik **`Donanım Sürücüsü`** sınıflandırması, **çift tık / sağ tık** (`Konumu Aç`, `Yolu Kopyala`, `Olaylarda Ara`) ve tam yol görünümü (`wordWrap(False)`) eklendi.
- **Şüpheli Ring 0 Konum / Anomali Vurguları:** Sahte *"virüs!"* alarmı üretmeden olgusal 3 kontrol eklendi — **`Temp` / `AppData` / `Users` / `Downloads` / `$Recycle.Bin`** altından çalışan, **diskten silinmiş** veya **`System32`/`DriverStore` dışında yayıncısız** sürücüler `⚠` ile en üstte vurgulanır.
- **Açılış Süresi (`Olay 100/101`), Pil Sağlığı & Uyandıranlar:** Donanım & Araçlar sekmesine eşik renkli son açılış süresi (`≥ 90 sn` kırmızı, `≥ 45 sn` sarı, altı yeşil), en çok yavaşlatan **ilk 5** uygulama, laptop **pil sağlığı (`%`, mWh, döngü)** ve ham NT yolları temizlenmiş **`powercfg /waketimers` / `/lastwake`** özeti eklendi.
- **AMD / Intel Canlı GPU Telemetrisi (`PDH` Fallback):** NVIDIA `nvml.dll` olmayan sistemlerde Windows **`pdh.dll`** sayaçlarıyla sıfır sürücü ve sıfır PowerShell kullanarak canlı GPU kullanımı ve VRAM takibi eklendi (sıcaklık dürüstçe `Yok (Windows PDH)` gösterilir).
- **95 Kurallı Bilgi Bankası (`65 → 95`) & Akıllı Eşleşme:** Riot Vanguard (`vgk.sys`), Easy Anti-Cheat, BattlEye, FACEIT AC, Ricochet, DXGI `0x887A0005`, Intel Arc/UHD, `GameInput`, `dwm.exe`, `stornvme 129`, `disk 157`, `ntfs 98`, `USBXHCI`, `WHEA 17/18/46`, Modern Standby `506/507`, `TPM-WMI 1796/1801` vb. eklendi; eşleştirici artık genel catch-all yerine en özgül kuralı seçer.
- **Gizlilik Öncelikli Manuel Güncelleme Kontrolü:** Sol alt menüdeki **`Güncelleme Kontrol Et`** butonu yalnızca tıkladığında GitHub Releases'e bağlanır (arka planda asla ağ çağrısı yapmaz), yerel dilde sürüm notlarını **`Segoe UI`** fontuyla ve `GitHub'daki son sürüm` başlığıyla gösterir.
- **Gerçek Sistem Düzeltmeleri:** Kapalı olmasına rağmen yanlış alarm veren `nvcontainer.exe` / salt `discord.exe` / salt `msiafterburner.exe` overlay eşleşmeleri düzeltildi; `sn` ve Türkçe uptime (`g`/`sa`/`dk`) birimleri tutarlı hale getirildi.

### 🎉 v1.7.0'da Neler Yeni? — Hibrit Resmi Sürücü Komuta Merkezi

> **Neyi neden yaptım?** Bilgisayara format attıktan sonra ya da günlük kullanımda *"Hangi sürücüm eksik, hangisi gerçekten güncel, laptop/anakartım için en doğrusunu nereden bulacağım?"* diye uğraşmak zorunda kalınmasını istemedim. Riskli 3. parti *"driver booster"* programlarına bulaşmadan, tamamen resmi kaynaklarla çalışan ve eski/yeni sistemleri birbirinden ayırt edebilen bir **Sürücü Komuta Merkezi** kurdum.

- **Eksik / Hatalı Aygıt & `HardwareID` Çözümleyici:** Sadece kurulu sürücüleri değil, Aygıt Yöneticisi'nde sarı ünlemli/sürücüsüz kalan aygıtları (`Code 28` / `Code 1`) ve `Microsoft Basic Display Adapter` durumunu da **`SÜRÜCÜ EKSİK`** rozetiyle en üstte listeler. `PCI` / `USB` / `HDAUDIO` / `INTELAUDIO` / `HID` kimliklerini okuyup gerçek üretici/çip ipucunu gösterir.
- **Tek Tıkla Resmi Windows Update (WUA) Sürücü Kurucu:** `Microsoft.Update.Session` (`Type='Driver'`) üzerinden sisteme uyumlu, Microsoft imzalı WHQL sürücülerini (LAN, Wi-Fi, Bluetooth, ses, chipset, touchpad, GPU WHQL) opsiyonel **Sistem Geri Yükleme Noktası** ile uygulama içinden indirip kurar.
- **Sistem Profili (Laptop / Masaüstü) & Doğrulanmış Üretici Araçları:** Cihazın laptop mu masaüstü mü olduğunu otomatik algılar, doğrudan kendi marka/anakart modelinin resmi destek sayfasına götürür ve gerekirse yalnızca doğrulanmış resmi araçları (`Lenovo Vantage`, `Dell Command Update`, `Intel DSA`, `NVIDIA App`) **`winget`** üzerinden kurar.
- **Hafif (GPU Hariç) / Tam Sürücü Yedekleme & Geri Yükleme:** Format veya büyük güncelleme öncesi `pnputil.exe` ile **Temel Yedek (GPU hariç — daha hafif)** ya da **Tam Yedek (GPU dahil)** alıp tahmini boyutu önceden görür, gerektiğinde klasörden geri yüklersin.
- **Doğrudan `.cab` / `.zip` Sürücü Paketi Kurucu (Sürükle-Bırak):** Microsoft Update Catalog'dan inen `.cab` veya üretici `.zip` dosyalarını WinRAR ile açmaya gerek kalmadan seçip ya da sürükleyip bırakarak kurabilirsin.
- **İki Kademeli Catalog Araması & Eski Nesil Sistem Rehberi:** `SUBSYS` kodu olan donanımlarda önce **Tam Eşleşme (`SUBSYS_...`)**, gerekirse **Genel Çip Ara** sunar; sistemin **`Windows 10` / `Windows 11`** sürümünü ve `SUBSYS` kodunu seçim rehberi olarak gösterir. BIOS yaşı 4+ yıl olan eski anakartlarda üreticinin destek sayfasına yönlendiren not çıkar; `NVIDIA Virtual Audio`, `TAP-Windows` gibi uygulamayla güncellenen sanal sürücüler sırf yaşları yüzünden `ESKİ` alarmı vermez.
- **Geri Alınabilir "Kontrol Ettim — Güncel Say" Onayı:** Hatasız, çökmesiz ve imzalı yaş uyarılarında (**PnP sürücü**, **GPU kartı** ve **BIOS rozeti**) kontrol edip tek tıkla **`Güncel (Onaylı)`** yapabilir, istediğin zaman geri alabilir ya da üst çubuktan topluca sıfırlayabilirsin (`QSettings`'te saklanır, Demo Modu'nda sisteme yazılmaz).

**Alınan Güvenlik Önlemleri:**
- **BIOS / UEFI Asla Otomatik Kurulmaz:** Firmware/BIOS/UEFI paketleri hem Python hem PowerShell katmanında WUA kurulumundan hariç tutulur; yalnızca salt-okunur bilgi rozeti/uyarısı olarak gösterilir. Manuel `.cab`/`.zip` paketlerinde de `Class=Firmware` / UEFI `ClassGuid` tespit edilirse kurulum engellenir.
- **Yanlış Sürücü (`OEM SUBSYS`) Ön-Kontrol Kalkanı:** `.cab`/`.zip` kurulumundan önce paketteki `.inf` kimlikleri yerel donanımlarla karşılaştırılır; başka üreticiye ait bir paket (ör. MSI anakarta Clevo/HP ses sürücüsü) **`pnputil.exe` hiç çalıştırılmadan** engellenir.
- **Arşiv & Komut Güvenliği:** `.zip` arşivlerinde **zip-slip (dizin aşma)** ve **1 GB** boyut sınırı uygulanır; hiçbir yerde `shell=True` kullanılmaz; `winget` kurulumu sıkı izin listesiyle (`_ALLOWED_WINGET_IDS`) sınırlıdır.
- **Onay & Gerçek Hata Koruması:** Tüm kritik işlemlerden (WUA kurulum, yedekleme, geri yükleme, `.cab`/`.zip` kurulumu, `winget`) önce yönetici (UAC) kontrolü ve varsayılanı **Hayır** olan 3 dilde (*"Emin misiniz?"*) onay penceresi çıkar. Elle verilen "Güncel Say" onayı ise o donanımda **herhangi bir hata, çökme, imzasızlık, eksiklik veya yeni WUA uyarısı** çıkarsa otomatik olarak iptal olur — gerçek hatalar asla gizlenmez.

### 🛠️ v1.6.1 Mini Güncelleme — Yeni Nesil NVMe (1.4 / 2.0) SMART Düzeltmesi

> **Neden bu mini güncellemeyi çıkardım?** Farklı laptop ve masaüstü bilgisayarlarda yaptığım gerçek donanım testlerinde yeni nesil NVMe 1.4/2.0 SSD'lerin (**Samsung PM9C1a / PM991a / PM9B1, Micron 2400, Kioxia Exceria Plus G3, Kingston NV3 / Renegade, MLD M500** vb.) **Yazılan (TBW), Hatalar ve Çalışma Saati** sayaçlarının boş (`—`) göründüğünü fark ettim ve bu hatayı giderdim.

- **NVMe 1.4 / 2.0 SMART Log Okuma Düzeltmesi:** `IOCTL_STORAGE_QUERY_PROPERTY` (`Log Page 0x02`) sorgusundaki `ProtocolDataRequestSubValue` parametresi Microsoft `stornvme.sys` standardına uygun olarak birincil **`0`** (Log Page Offset) yapılacak şekilde düzeltildi (`0xFFFFFFFF` yalnızca eski kontrolcüler için yedek olarak bırakıldı); ayrıca `StorageAdapterProtocolSpecificProperty (49)` → `StorageDeviceProtocolSpecificProperty (50)` sırası, hizalamalı yanıt tamponu (`640` bayt), boş stub koruması ve OEM / Intel VMD / RST sürücüleri için `GENERIC_READ | GENERIC_WRITE` yedek erişimi eklendi.
- **Doğru NVMe Bilgi Notu (TR / EN / ES):** Sürücü veya Intel VMD/RAID kısıtlaması nedeniyle gelişmiş NVMe SMART verisi alınamayan disklerde artık yanıltıcı *"SATA SMART sayaçları"* yazısı yerine doğru NVMe bilgi notu gösteriliyor.
- **SATA SSD ATA SMART Desteği (Yönetici Modunda):** **Kingston SA400, Samsung 860/870 EVO, Crucial MX/BX, WD/SanDisk, Intel** gibi 2.5" SATA SSD'ler için salt-okunur `SMART_RCV_DRIVE_DATA` + `IOCTL_ATA_PASS_THROUGH` okuyucu eklendi (üreticiye özel birim dönüşümleriyle **Yazılan TBW · Okunan · Yıpranma % · Açılış · Güvensiz Kapanma · Sıcaklık · Çalışma Saati**; normal modda çalıştırılırsa alt barda açık Yönetici ipucu gösterilir).

### 🎉 v1.6.0'da Neler Yeni?

> **Neden bu güncellemeyi getirdim?** Bir çökme sorununu çözdükten sonra bile eski `.dmp` dosyaları ve geçmiş Olay Günlüğü kayıtları listede kalıp sağlık puanını düşürmeye devam ediyordu. Karmaşık sistem klasörleriyle uğraşmadan, Windows dosyalarına zarar vermeden eski kayıtları doğrudan uygulama içinden güvenle temizleyebilmen için **v1.6.0**'ı hazırladım.

- **Güvenli Çökme Dökümü Silme (Geri Dönüşüm Kutusu):** **BSOD ve Minidump** sekmesinde seçili dökümü detay kartındaki **`Sil`** butonuyla, listede **sağ tık → `Sil`** menüsüyle veya **`Delete`** tuşuyla silebilirsin. Dosyalar kalıcı olarak yok edilmez, onay sonrası Windows **Geri Dönüşüm Kutusu'na** gönderilir; sağlık puanı anında güncellenir. Harici (`[EXT]`) dosyalarda diskteki dosyaya dokunulmaz, yalnızca listeden kaldırılır.
- **Tek Tıkla `30+ Gün Temizle`:** 30 günden eski tüm yerel çökme dökümlerini (`Minidump`, `LiveKernelReports`, `CrashDumps`) onay alarak topluca Geri Dönüşüm Kutusu'na taşır ve sağlık puanını anında tazeler (sistem klasörleri için gerekirse tek tıkla UAC yönlendirmesi yapar).
- **Güvenli Windows Olay Günlüğü Sıfırlama (`System` / `Application`):** **Olaylar** sekmesindeki **`Günlüğü Sıfırla...`** penceresinden yalnızca `System` ve/veya `Application` günlüklerini güvenle sıfırlayabilirsin. Varsayılan olarak açık **`.evtx` yedekleme** (`Belgeler\WhyCrash_Backups`) ile eski kayıtlar korunur; Windows **`Security` günlüğüne kesinlikle dokunulmaz** (antivirüs/Defender uyarılarını önler). Temizlik sonrası tarama ve sağlık puanı otomatik yenilenir.
- **Arayüz & Yerleşim Düzeltmesi:** **BSOD** ve **Olaylar** sekmelerindeki *Önerilen Araç Kutusu Kontrolleri* çubuğu dikey düzene alınarak uzun Türkçe/İspanyolca butonların sağ paneli taşırması ve `Sil` butonunu gizlemesi tamamen giderildi.

### 🎉 v1.5.2'da Neler Yeni?

- **Seçili Disk SMART Detay Şeridi (Her Zaman Görünür):** **Disk & SMART Sağlığı** tablosunun hemen altında fareyle üzerine gelmeden doğrudan okunabilen rozet şeridi eklendi — NVMe disklerde **Okunan · Yazılan · Yedek Alan (%) · Açılış · Güvensiz Kapanma · Çalışma Süresi (`~yıl`)**, HDD'lerde ise çalışma süresi ve kısa donanım açıklaması tek satırda gösteriliyor.
- **Hafif Disk `Yenile` Butonu:** Sadece disk SMART verilerini arka planda tazeleyen `Yenile` butonu eklendi; tüm Olay Günlüğü/BSOD taramasını tekrarlamadan güncel sıcaklık ve TBW değerlerine anında bakılabilir.
- **Koyu/Açık Tema & TR/EN/ES Cilası:** Detay şeridi hem koyu hem açık temada yüksek kontrastla ve üç dilde tam çeviriyle doğrulandı.
- **Mini Güncelleme — PDF Rapor, Gizlilik ve Sürükle-Bırak Düzeltmesi:**
  - **Yenilenen Vektör PDF Tasarımı & Eksik Donanım/SMART Verileri:** Koyu üst şerit, kategori sağlık ilerleme çubukları, tablo/kart bölünmesini önleyen sayfalama ve **`Sayfa X / Y`** üst/alt bilgisi eklendi; `.md`, `.html`, `.pdf` ve `summary.json` çıktılarının tamamı artık **10 sütunlu Disk & SMART tablosunu** (**Okunan · Yazılan · Çalışma Saati** + NVMe **Açılış / Güvensiz Kapanma / Yedek Alan %**), **RAM DDR/XMP/EXPO** ve **Güvenlik/Kararlılık** rozetlerini içeriyor.
  - **%100 Gizlilik & Aktif Dil Uyumu:** `Kişisel verileri anonimleştir` açıkken `.md`, `.html`, `.pdf` ve destek paketi `.zip` içindeki `summary.json` dahil 4 çıktıda da kişisel bilgiler ve disk seri numaraları temizleniyor; tüm rapor etiketleri aktif uygulama diline (TR/EN/ES) birebir uyuyor.
  - **BSOD Fotoğraf & Ana Pencere Sürükle-Bırak Düzeltmesi:** Hem normal hem **Yönetici (Admin)** modunda (`WM_DROPFILES` / UIPI) sürükle-bırak çalışacak şekilde düzeltildi; `Ctrl+V` ile görsel yapıştırma ve `.jfif` / `.tif` / `.tiff` formatları eklendi.
  - **Sürücü Sağlığı & Yanlış Pozitif Düzeltmesi:** Microsoft yerleşik (`2006-06-21`) ve Intel yonga seti (`1970-01-01` / `1968-07-18`) yer tutucu tarihli sürücüler artık gereksiz yere `ESKİ` olarak işaretlenmiyor; sürücü olay eşleştirmesi tam kelime eşleşmesine geçirilip genel sözcükler (`manager`, `register`, `client`, `local`, `core`, sayılar vb.) filtrelenerek sağlıklı sürücülerdeki yanlış pozitif `UYARI` etiketleri kaldırıldı.

### 🎉 v1.5.1'da Neler Yeni?

- **Disk & SMART Sağlığı Tablosuna Yeni `Yazılan` (TBW) Sütunu:** NVMe SSD'lerin kendi donanım/firmware sayacından (`Log Page 0x02`, `DataUnitsWritten`) okunan **gerçek toplam yazılan veri** artık ayrı sütunda (örn. `82.7 TB`) gösteriliyor; hiçbir tahmin veya ek sürücü kullanılmıyor.
- **NVMe SMART Detay İpucu & Rapor Desteği:** Satırın üzerine gelince **Okunan · Yazılan · Açılış Sayısı · Güvensiz Kapanma** sayaçları görünüyor; yeni `Yazılan` sütunu Markdown, HTML ve PDF raporlarına da eklendi.
- **Mekanik HDD'ler Neden `—` Gösteriyor?** Dönen plakalı HDD'lerde NAND flash hücresi olmadığı için yıpranma (`%`) ve TBW sayacı bulunmuyor; masaüstü SATA HDD'ler de bu değeri firmware'de raporlamadığı için tahmin uydurmak yerine temizce `—` gösteriliyor.

### 🎉 v1.5.0'da Neler Yeni?

- **Doğrudan NTFS `$MFT` Disk Analizörü (`core/ntfs_mft.py`) + Paralel Yedek:** Yönetici olarak çalıştırıldığında NTFS sürücülerinin `$MFT` tablosu salt-okunur (`GENERIC_READ`) doğrudan okunarak yüz binlerce dosya saniyeler içinde taranır; yetkisiz, NTFS dışı veya engelli durumlarda otomatik olarak paralel `os.scandir` taramasına geçer.
- **4 Alt Sekmeli Detaylı Depolama Görünümü:** Üstte sabit canlı sürücü kartları ve tarama motoru rozeti (`NTFS MFT` / `Hızlı Tarama`); altta **Özet ve Grafik**, **Klasör Ağacı ve Harita** (lazy `QTreeView`, `%` çubukları, breadcrumb ve saf `QPainter` etkileşimli alan haritası), **En Büyük Dosyalar ve Türler** (aranabilir en büyük 100 dosya + uzantı dağılımı) ve **Yüklü Uygulamalar**.
- **Güvenli Sağ Tık & NTFS Sistem Dosyası Filtresi:** Win32 `SHOpenFolderAndSelectItems` ile boşluklu/Türkçe yollarda bile doğru çalışan *Explorer'da Göster*, *Yolu Kopyala* ve *Haritada Yakınlaş*; `$` ile başlayan NTFS meta dosyaları (`$MFT`, `$LogFile`, `$Extend` vb.) artık Windows/sistem anahtarıyla tek tıkla gizlenir.
- **Gerçek NVMe SMART Sağlık Verileri (Sürücüsüz):** Windows'un yerleşik `IOCTL_STORAGE_QUERY_PROPERTY` (NVMe Log Page `0x02`) çağrısıyla NVMe SSD'lerde de gerçek çalışma saati (`PowerOnHours`), gerçek aşınma (`PercentageUsed`) ve medya sağlığı verileri okunur — ek çekirdek sürücüsü gerektirmez.
- **Koyu Tema ve İlerleme Cilası:** `QTreeView` ve boş tablo `QHeaderView` koyu tema stilleri tamamlandı; `%` çubuğu çift metin/satır hizalaması ve 2 GB üstü canlı tarama ilerlemesindeki 32-bit taşma düzeltildi.

### 🎉 v1.4.0'da Neler Yeni?

- **Depolama & Uygulamalar (Yeni 7. Sekme):** `WM_DEVICECHANGE` USB tak-çıkar algılamalı canlı sürücü kartları, iptal edilebilir disk alanı analizörü (saf `QPainter` halka grafik, 9 kategori, en büyük 25 klasör, anında Windows/sistem dosyaları aç/kapat) ve kayıt defterinden yüklü uygulamalar listesi (arama + sürücü filtresi).
- **Canlı Sistem İzleyici (Sürücüsüz):** Çekirdek sürücüsü (WinRing0 vb.) kullanmadan Win32 `GetSystemTimes`, `GlobalMemoryStatusEx` ve isteğe bağlı `nvml.dll` (NVIDIA GPU) üzerinden 60 örnekli canlı CPU/RAM/GPU grafikleri.
- **RAM XMP/EXPO, Güvenlik/Kararlılık ve Başlangıç Çakışma Algılayıcı:** DDR türü, hız, voltaj ve XMP/EXPO durumu; TPM 2.0, Secure Boot, VBS, Hızlı Başlatma, HAGS, Disk Belleği (Pagefile) ve Hata Dökümü rozetleri; çakışan overlay, anti-cheat/tuning ve çoklu antivirüs algılayıcısı.
- **Demo Modu Bilgilendirmesi:** Demo Modu elle açıldığında verilerin simüle edildiğini hatırlatan ("bir daha gösterme" seçenekli) uyarı penceresi.

### 🎉 v1.3.0'da Neler Yeni?

`v1.2.0` sonrası WhyCrash'i sadece olay okuyan bir araç olmaktan çıkarıp donanım sağlığını takip eden, sessiz çökmeleri yakalayan ve güvenli onarıma bağlayan eksiksiz bir masaüstü tanı aracına çevirmek istedim:

- **`LiveKernelReports` (`[LKR]`) Desteği:** Windows mavi ekran vermeden GPU sürücüsü sıfırlandığında (`0x141`, `0x117`, `0x193`, `0x1A8`) veya USB3/WHEA sorunu oluştuğunda `C:\Windows\LiveKernelReports\` altına sessiz dökümler yazar. Bunları da tarayıp **Döküm Türü** filtresine (`Tümü / BSOD / Live Kernel / Uygulama Çökmesi`) ve ilgili olay kümelerine dahil ettim. Tam BSOD olmadıkları için sağlık puanında daha hafif ağırlık alırlar ve açılış BSOD uyarısına karışmazlar.
- **Donanım, BIOS Yaşı ve Disk/SMART Sağlığı (Yeni 6. Sekme — Donanım & Araçlar):** Harici hiçbir kütüphane eklemeden PowerShell/WMI üzerinden CPU, RAM, anakart, BIOS sürümü/yaşı (3 yıl üstü uyarı) ve fiziksel disk SMART değerlerini (sıcaklık, yıpranma `%`, okuma/yazma hatası, çalışma saati) okuyorum. Sağlıksız veya uyarılı diskler kararlılık skoruna doğrudan yansıyor; rapor ve YZ istemlerinde disk seri numaraları anonim kalıyor.
- **Güvenli Teşhis & Onarım Araç Kutusu + Akıllı Köprüler:** `DISM /CheckHealth`, `sfc /verifyonly`, `chkdsk C: /scan`, `powercfg /sleepstudy`, `powercfg /batteryreport`, `sfc /scannow`, `DISM /RestoreHealth`, `ipconfig /flushdns` ve `mdsched.exe` araçlarını canlı konsollu tek panelde topladım (`shell=True` kullanılmaz, yönetici kontrolü ve onarım öncesi açık onay penceresi var). Olay, BSOD veya olay kümesi detayından önerilen araca tıkladığında doğrudan ilgili satır vurgulanıp önüne gelir.
- **Olay Kümesi YZ Analizi & Genel Sistem AI Danışmanı:** Olay kümesi penceresine tüm zaman çizelgesini, sürücüleri, güncellemeleri ve donanım profilini tek kök neden hipotezinde birleştiren YZ analizi ekledim. Genel Bakış'taki **Genel Sistem AI Danışmanı** ise tüm tarama özetinden öncelikli 3 güvenli aksiyon adımını çıkarıyor.
- **Tarama Geçmişi ve "Ne Değişti?" (Baseline Snapshot & Diff):** Her taramanın kişisel veri içermeyen hafif özetini yerel olarak saklıyorum. Üst çubuktaki **Karşılaştır** penceresinde sağlık skoru, 4 alt kategori, yeni güncellemeler, değişen sürücüler, yeni/çözülen olay kümeleri, yeni dökümler ve disk yıpranma farklarını görebilirsin.
- **Sistem Tepsisi Nöbetçisi (`--tray`) ve Bildirimler:** İstersen pencereyi kapatınca tepsiye küçültebilir, Windows ile tepside başlatabilir ve yeni **Kritik olay**, **BSOD** veya **`LiveKernelReports`** yakalandığında anlık masaüstü bildirimi alabilirsin.
- **Harici `.evtx`, Özel Yoksayma (Mute), WER Özeti ve Destek Paketi (`.zip`):**
  - Başka PC'den dışa aktarılmış `.evtx` günlüklerini butonla veya sürükle-bırak ile açabilirsin (`[EXT]` etiketli).
  - Zararsız olduğunu bildiğin `Sağlayıcı + Olay ID` çiftlerini tek tıkla **Yoksay** listesine alıp sağlık skorundan hariç tutabilirsin.
  - `Win32_ReliabilityRecords` üzerinden **Son Uygulama Çökmeleri (WER)** özetini ekledim (`CrashDumps` ve Olay `1000/1002` ile tekilleştirilir, yalnızca *Uygulama ve Servisler*'e düşük/tavanlı etki eder).
  - Dışa Aktar menüsüne tek tıkla anonim **Destek Paketi (`.zip`)** ekledim (`report.html`, `report.md`, `report.pdf`, `summary.json`).
- **Önemli Düzeltmeler ve Altyapı:**
  - Windows Güncelleme başlıkları için çevrimdışı **`TR ↔ EN ↔ ES`** çevirici ekledim; dil değiştirince güncelleme adları da anında seçili dile geçiyor.
  - Demo Modu'ndan çıkınca örnek bekleyen güvenlik güncellemesi bandının ekranda kalması sorununu düzelttim.
  - Büyük `main_window.py` dosyasını modüler sekmelere ayırdım ve `tests/` altında 22 testlik otomatik `unittest` paketi oluşturdum.

### 🎉 v1.2.0'da Neler Yeni?

`v1.1.0` sonrasında arkadaşlarımdan gelen gerçek geri bildirimler ve kendi bilgisayarımdaki canlı testler sonucunda uygulamayı gerçekten bir üst seviyeye taşıyan bu güncellemeyi hazırladım:

- **Hata İlişkilendirme Motoru (İlişkili Olay Kümeleri):** Aynı donanım/sürücü ailesini ve `±15 dk` zaman penceresini paylaşan dağınık olaylarla son 30 gündeki gerçek BSOD dökümlerini tek bir kök-neden kartında topluyorum. Kartta **etkilenen donanım**, **olası neden**, **güven seviyesi**, **durum**, olası nedenler/çözümler ve çift tıklayarak ilgili olay veya BSOD satırına zıplayabileceğin bir **Olay Geçmişi / Zaman Çizelgesi** var.
- **Sağlık Puanı v2 (4 Alt Kategori + Zaman Ağırlığı + Kernel/Uygulama Ayrımı):** Eski BSOD'ların ve çok sayıda orta seviye kaydın puanı `10/100`'e kilitlemesi benim de hoşuma gitmiyordu; sistemi baştan düzenledim:
  - Artık **Sistem Kararlılığı**, **Sürücü ve Donanım**, **Ağ Sağlığı** ve **Uygulama ve Servisler** alt puanlarıyla gerçek tabloyu tek bakışta görebiliyorsun.
  - Zaman ağırlığı eklendi (`>90 gün` eski BSOD puan kırmıyor).
  - **Kritik düzeltme:** `AppData\Local\CrashDumps` içindeki kullanıcı modu (`MDMP (User-Mode)`) uygulama çökmeleri artık gerçek **Kernel BSOD** veya çekirdek sürücüsü (`.sys`) gibi cezalandırılmıyor; yalnızca *Uygulama ve Servisler*'e hafif/tavanlı etki ediyor ve *Kernel Çökme Kümesi*'ne karışmıyor.
- **Ayrı Windows Güncellemeleri Sekmesi + 72 Saatlik Etki Analizi:** `Microsoft.Update.Session` geçmişini `Get-HotFix` ile birleştirdim. Güncellemeleri **Güvenlik / Sürücü / Normal / İsteğe Bağlı** şeklinde filtreleyebilir, her güncellemenin **öncesindeki ve sonrasındaki 72 saatlik** hata farkını (kesilen ve yeni başlayan hatalar) görebilirsin. Arka planda bekleyen güncellemeler kontrol ediliyor; **Güvenlik Güncellemesi** varsa Genel Bakış'ta öneri bandı çıkıyor.
- **Birleşik Sürücüler ve GPU Sekmesi (NVIDIA / Intel / AMD):** Üstte ekran kartı kartlarında okunabilir sürüm numarası (ör. GeForce `582.78`), sürücü yaşı, GPU çökme/TDR sayısı ve resmi indirme sayfası bağlantısı yer alıyor; altta ise tüm PnP sürücü envanterini **Sorunlu / Eski / İmzasız / Sağlıklı** ve cihaz sınıfına göre filtreleyebiliyorsun.
- **Tarih ve Arama Filtreleri (Olaylar & BSOD):** Her iki sekmeye hızlı tarih preset'leri (`Tümü / 24s / 7g / 30g / 90g / Özel Aralık`) ve BSOD sekmesine arama kutusu eklendi.
- **Açılışta Yeni BSOD Bildirimi:** Son oturumundan sonra yeni bir **gerçek Kernel BSOD** dökümü oluştuysa açılışta tek tıkla inceleme önerisi çıkıyor (ilk açılışta eski kayıtlarla rahatsız etmez).
- **Arayüz ve Rapor İyileştirmeleri:** Genel Bakış sekmesi küçük pencerelerde sıkışmaması için kaydırılabilir yapıldı, sol menü genişletildi ve HTML/Markdown/PDF raporlarına **kategori sağlık puanları**, **ilişkili olay kümeleri** ve **GPU sürücü özeti** eklendi.

### 🎉 v1.1.0 Büyük Güncellemede Neler Değişti?

İlk sürümün (`v1.0.0`) ardından kendi bilgisayarımda ve gerçek günlükler üzerinde test ederek gelen eksikleri tek seferde toparladım ve büyük bir güncelleme olarak yayınladım:

- **Tam İspanyolca (`ES`) desteği eklendi:** Arayüz, raporlar, 65 kayıtlı bilgi bankası, YZ istemleri ve çevrimdışı ham olay çevirmeni artık **English (EN) / Türkçe (TR) / Español (ES)** olarak 3 dilli çalışıyor. Sol alttan açılır dil menüsüyle anında geçebiliyorsun.
- **YZ yanıtlarında kesin dil uyumu + Türkçe karakter düzeltmesi:** Program **TR** ise YZ çıktısı tamamen Türkçe, **EN** ise tamamen İngilizce, **ES** ise tamamen İspanyolca geliyor (ham log farklı dilde olsa bile). SSE akışındaki `ISO-8859-1` kaynaklı Türkçe karakter bozulması (`Ä°`, `Ã¼`, `ÅŸ`) tamamen düzeltildi; her dilin YZ notu ayrı saklanıyor.
- **PDF Rapor Çıktısı:** Ekstra bir kütüphane eklemeden PyQt6'nın yerleşik PDF motoruyla (`QPrinter` + `QTextDocument`) temiz, yazdırmaya uygun anonim `.pdf` raporu alabilirsin.
- **İsteğe bağlı Bulut YZ (OpenRouter & Gemini API — BYOK):** Yerel Ollama / LM Studio yanına kendi anahtarınla kullanabileceğin **OpenRouter** ve **Gemini API** eklendi.
  - API anahtarların sağlayıcıya özel olarak yalnızca kendi Windows kullanıcı profilinde (`QSettings`) saklanır; uygulama içinden sonradan düzenleyip silebilirsin (**`✓ Kayıtlı`** / **Göster** / **Temizle**).
  - OpenRouter için gerçek `/auth/key` doğrulaması ve canlı katalogdan test edilmiş ücretsiz teknik model önerileri eklendi (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free`, `prime-intellect/intellect-4:free` vb.).
  - Bulut sağlayıcı seçildiğinde anonimleştirme otomatik işaretlenir ve dış sunucuya veri gideceğine dair açık uyarı gösterilir.
- **BSOD Fotoğraf Analizörü (Yerel Windows OCR + Vision YZ):** Telefonla çektiğin mavi ekran fotoğrafını sürükleyip bırakabilirsin. Önce Windows'un kendi yerleşik `Windows.Media.Ocr` motoruyla tamamen çevrimdışı okuyup bilgi bankasıyla eşleştirir (yazım hatası olursa metni düzeltip *KB Yeniden Eşleştir* diyebilirsin). İstersen görseli doğrudan Vision destekli YZ modeline de yorumlatabilirsin.
- **Gelişmiş Harici `.dmp` İnceleme, Sürükle-Bırak ve Otomatik WinDbg Kurulumu:** Arkadaşının `.dmp` dosyasını pencereye sürükleyip bırakabilirsin. Harici dökümler `[HARİCİ]` etiketi alır, kendi bilgisayarının Windows Update geçmişiyle karışmaz ve yerel sağlık puanını düşürmez. Bilgisayarında WinDbg (`cdb.exe`) kurulu değilse tek tıkla **`winget`** üzerinden otomatik kurup `!analyze -v` çalıştırır.
- **65 Kayıtlı Denetlenmiş Bilgi Bankası (34 → 65):** Tüm **26 çekirdek BSOD** durdurma kodu, **6 kullanıcı modu MDMP istisnası** (`0x80000003`, `0xC0000409`, `0xC0000005`, `0xC00000FD`, `0xC0000374`, `0xE0434352`) ve gerçek sistem taramasında karşılaştığım olaylar eklendi. Yanlış yönlendirme riskine karşı `volmgr 161/162` ayrımı (`161` = başarısız, `162` = başarılı), `live-kernel-141-117` kısa anahtar kelime çakışması ve `match_bugcheck()` öncelik sırası düzeltildi. Kural eşleşmeyen kayıtlarda bile bağlama göre yedek çözüm adımları gösteriliyor.
- **Çevrimdışı Ham Olay Çevirisi (`TR ↔ EN ↔ ES`):** Windows'un Türkçe döndürdüğü yaygın ham olay metinleri (`6008`, `41`, `1001`, `1000`, `1002`, `7000`, `7009`, `7023`, `7038`, `20`, `1014`, `8193`, `1017`, `264`, `31`, `5` vb.) uygulama diline çevrimdışı çevriliyor; üstteki **Orijinal** düğmesiyle tek tıkla ham metne dönebilirsin.

### Yapay zeka olmadan da çalışır

WhyCrash'i kullanmak için herhangi bir yapay zeka kurman veya API anahtarı girmen gerekmez:

- **65 kayıtlı EN/TR/ES Bilgi Bankası** ve akıllı gürültü filtresi (`DCOM 10016/10010`, `DSM 131`, `Kernel-EventTracing`, `Schannel`, `Kernel-PnP 219`, `WMI 63`)
- **Saf Python Minidump okuyucu** (`MDMP`, `PAGEDU64`, `PAGEDUMP`) + sürükle-bırak harici `.dmp` inceleme + opsiyonel WinDbg
- **Windows OCR ile çevrimdışı BSOD fotoğrafı okuma**
- **72 saatlik Windows Update korelasyonu** (`Get-HotFix`)
- **Canlı İzleme (5 sn) & Demo Modu**, Koyu/Açık tema, anlık **EN / TR / ES** geçişi
- **Anonim HTML, Markdown ve PDF rapor çıktısı**

### İsteğe Bağlı Yerel & Bulut YZ Kurulumu

#### 1. Yerel YZ — Ollama Kurulumu ve Önerilen Modeller (Varsayılan · %100 Çevrimdışı)

PowerShell veya Windows Terminal'i açıp şu komutu çalıştırman yeterli:

```powershell
winget install Ollama.Ollama
```

İstersen doğrudan [ollama.com/download](https://ollama.com/download) adresinden kurulum dosyasını indirip kurabilirsin. Kurulumdan sonra doğrulamak için:

```powershell
ollama --version
```

> Kurulumdan hemen sonra `ollama` komutu tanınmazsa PowerShell penceresini kapatıp yeniden aç (`PATH` yenilenir).

Donanımına göre önerdiğim modeller:

| Model | Yaklaşık Boyut | İndirme Komutu | Kullanım Amacı |
| :--- | :---: | :--- | :--- |
| **`qwen2.5:3b`** | ~2.0 GB | `ollama pull qwen2.5:3b` | **Düşük RAM/VRAM için ilk önerim.** Hızlıdır, TR/EN/ES özetlerde dengeli. |
| **`gemma3:4b`** | ~3.3 GB | `ollama pull gemma3:4b` | 4–6 GB VRAM / 8–16 GB RAM varsa çok akıcı ve net açıklamalar verir. |
| **`qwen2.5vl:3b`** | ~3.2 GB | `ollama pull qwen2.5vl:3b` | **BSOD fotoğraf (Vision) analizi** için yerel görsel model. |
| **`qwen2.5:7b`** | ~4.7 GB | `ollama pull qwen2.5:7b` | 8 GB+ VRAM veya 16 GB+ RAM varsa daha derin kök neden yorumları için ideal. |

Kurduktan sonra sol menüden **YZ Ayarları** → **Ollama** seçip **Doğrula ve Modelleri Yükle**'ye basman yeterli.

> **LM Studio kullanıyorsan:** Uygulamanın **Local Server** sekmesinden sunucuyu başlat (varsayılan `http://localhost:1234/v1`) ve WhyCrash'te sağlayıcı olarak **LM Studio** seç.

#### 2. İsteğe Bağlı Bulut YZ (BYOK) — API Anahtarı Nasıl Alınır?

Güçlü bir yerel GPU'n yoksa veya bulut modelleri denemek istiyorsan kendi API anahtarını bağlayabilirsin. Anahtarların yalnızca kendi bilgisayarındaki Windows kullanıcı profilinde (`QSettings`) saklanır; istediğin zaman **Göster / Düzenle / Temizle** yapabilirsin ve anonimleştirme varsayılan olarak açık kalır.

##### Google Gemini API (Google AI Studio)
1. [aistudio.google.com/apikey](https://aistudio.google.com/apikey) adresine git ve Google hesabınla giriş yap.
2. **Create API key** düğmesine tıklayıp yeni bir anahtar oluştur ve kopyala.
3. WhyCrash'te sol menüden **YZ Ayarları** → **Gemini API (Bulut · BYOK)** seç.
4. Anahtarı **API Anahtarı** kutusuna yapıştır ve **Doğrula ve Modelleri Yükle**'ye bas.
5. Önerilen modellerden birini seç (ör. `gemini-3.6-flash`, `gemini-3.5-flash-lite` veya `gemini-2.5-flash`) ve **Kaydet**'e bas. *(Hem metin hem BSOD fotoğraf analizini destekler.)*

##### OpenRouter
1. [openrouter.ai/keys](https://openrouter.ai/keys) adresine git ve hesabınla giriş yap.
2. **Create Key** düğmesine tıklayarak bir API anahtarı oluştur ve kopyala.
3. WhyCrash'te sol menüden **YZ Ayarları** → **OpenRouter (Bulut · BYOK)** seç.
4. Anahtarı **API Anahtarı** kutusuna yapıştır ve **Doğrula ve Modelleri Yükle**'ye bas (anahtarın `/auth/key` üzerinden gerçekten doğrulanır).
5. Ücretsiz ve teknik analizde güçlü modellerden birini seç (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free` vb.) ve **Kaydet**'e bas.

### İndirme ve Sürümler

- **GitHub Releases:** [Releases sayfası](https://github.com/f0rlinux-git/WhyCrash/releases)
- **v2.0.0 paket içeriği (`releases/v2.0.0/`):** `WhyCrash.exe`, `WhyCrash-v2.0.0-win64.zip`, `WhyCrash-v2.0.0-win64.rar`, `SHA256SUMS.txt`

### Güvenlik ve Windows Defender Notu

> İmzalanmamış PyInstaller `.exe` dosyaları Windows Defender'da zaman zaman yanlış pozitif (false-positive) uyarı verebilir. Dosyanın bütünlüğünü aşağıdaki SHA-256 değeriyle doğrulayabilir ya da kaynak koddan kendin derleyebilirsin.

**WhyCrash v2.0.0 (`WhyCrash.exe`) SHA-256:**
```text
5b1af931bf4db3e3232427ef00648f0f29861ee36a97832037dc0401a83e67b4
```

```powershell
Get-FileHash .\WhyCrash.exe -Algorithm SHA256
```

Kaynak koddan çalıştırmak veya kendi `.exe` dosyanı derlemek için:

```powershell
git clone https://github.com/f0rlinux-git/WhyCrash.git
cd WhyCrash
pip install -r requirements.txt

python main.py          # Çalıştır
python main.py --demo   # Demo verisiyle dene
python build_exe.py     # Taşınabilir dist/WhyCrash.exe derle
```

---

<a id="english"></a>
## 🇬🇧 English

I built **WhyCrash** so you don't have to dig through dozens of cryptic `Kernel-Power 41`, `0x00000116`, or `BugCheck 1001` entries in Windows Event Viewer whenever your PC randomly restarts or blue-screens. It puts everything on one clean screen in plain language (**English, Turkish, and Spanish**).

By default, everything runs locally on your machine with zero telemetry. Optional cloud AI providers (OpenRouter / Gemini API) are strictly Bring-Your-Own-Key (BYOK) and only send anonymized prompts when you explicitly enable them.

### 🚀 v2.0.0 Major Update — Network Radar, LatencyMon-Lite, Black Box, Timeline, Health Certificate, Guide & Responsive UI

- **🌐 Network / Lag Culprit Radar & Power Management:** Active adapter speed, gateway, **EEE** & power-saving flags, 7d/30d **`Event 27 / 5002 / 5005 / 10400`** resets; zero-subprocess **`IcmpSendEcho` dual-line live ping** (gateway vs. `1.1.1.1`, jitter/loss % and local-vs-ISP diagnosis); **Modern Standby (`S0`) vs. `S3`**, power plan, **PCIe ASPM**, and **USB Selective Suspend**.
- **⚡ Driverless LatencyMon-Lite & Gaming Stability:** Zero-driver PDH **`% DPC Time`**, **`% Interrupt Time`**, **Hard Page Faults/sec**, **`NtQueryTimerResolution` (`ms`)**, and top process spike; RAM channel (**Single/Dual**), **MPO**, **GPU TDR (`TdrDelay`)**, **Resizable BAR**, and **`Event 37`** thermal throttling counters.
- **🖤 60s In-Memory Black Box & App Crash Module Detective:** Zero-disk-write 60s ring buffer (auto-freeze on critical events + manual **Freeze Snapshot** viewer); plain-language analysis for `nvwgf2umx.dll`, `vcruntime140.dll`, `d3d11.dll`, `vgk.sys`, `0xc0000005`, etc., with direct **App Center** fix links.
- **📈 Unified Crash Timeline & 🏅 PC Health Certificate (PNG / PDF):** Merges Windows Updates, drivers, BSODs, `LiveKernelReports`, WHEA, WER, and network resets into a **7d/30d dual-lane chart** with 48h causality hints. Exports anonymized single-page **PC Health Certificate (PNG / PDF)** cards.
- **❓ Trilingual In-App Guide & 🔔 Smart Tray Sentinel:** Searchable **20-topic** glossary (**EN / TR / ES**) via **`? Guide — What Is What?`**; dedicated click-to-jump tray alerts for **`WHEA` → Events**, **`LKR/GPU TDR` → BSOD**, and **`SMART` (>=60 °C) → Hardware**.
- **🛡️ Neutral `System Security: 5/5` Naming:** Renamed security row/badge & certificate label to **`System Security:` / `Security: 5/5 Ready`** (keeping FACEIT AC / Vanguard notes strictly inside tooltips).
- **⚡ 53× Faster App Center & Small-Screen Laptop Support:** App Center tab switch cut from `~1,715 ms` to **`~20–32 ms`**; reusable **`FlowLayout`**, `860×540` min window, and responsive sidebar (`224/256 px`) eliminate overflow on **`1280×720` / `1366×768` (125–150% DPI)** screens (`210/210` tests passing).

### 🛠️ v1.9.1 Patch — Resilient `winget` Queue, User-Scope Guidance & Auto-Retry

- **VPN / Network-Last Ordering:** Automatically moves connectivity-disrupting packages (`Cloudflare.Warp`, `Tailscale`, `WireGuard`, `OpenVPN Connect`, `Proton VPN`, `Mullvad VPN`, etc.) to the end of the queue.
- **`--source winget`, Exit `3010`/`1641` & Auto-Retry:** Avoids unnecessary `msstore` lookup errors, treats `3010`/`1641` as **`Done (Reboot needed)`**, waits 5s and retries once on transient DNS/network errors (`0x80072ee7`/`12007`), and fixes UTF-8/Latin1 WinHTTP mojibake.
- **Plain-Language User-Scope Guidance:** Flags Admin-blocked user-scope packages (e.g., `uv`, `MinGit`) as **`Non-Admin Required`** with step-by-step instructions and **`Copy User-Scope Command`**.
- **Click-Row Log Inspection & `Retry Failed`:** Inspect individual package output by clicking any row and retry only failed items after queue completion (`171/171` tests passing).

### 🎉 v1.9.0 Major Update — App Center (Install • Update • Uninstall)

- **Post-Format Bulk Install (`Install`):** Curated catalog of **138 verified official `winget` apps** across 10 categories and 6 one-click presets (*Fresh PC, Gaming, Developer, Student & Office, Creator, System Runtimes*), live `winget search`, cancellable silent queue dialog (`AppQueueDialog`), and PowerShell batch script copy.
- **Pre-Format Backup & Restore Profiles (`.json`):** Export installed PC apps as a privacy-safe `.json` profile (no username, hostname, or local paths) and drag-and-drop it back onto WhyCrash after reinstalling Windows (compatible with both WhyCrash v1 and standard Microsoft `winget export` JSON).
- **Bulk Updates (`Update`) & Embedded Deep Uninstaller (`Uninstall`):** Unified `winget upgrade` scanner/runner alongside the existing 6-layer `UninstallerTabWidget` in one **App Center** view (preserving `Storage → Installed Apps` deep-link).
- **Smarter Installed Detection:** Normalizes `.EXE`/`.MSI` and BCP-47 locale suffixes (e.g., `Mozilla.Thunderbird.tr`) plus a conservative, version-pinned Windows Registry fallback for apps absent from `winget` (e.g., `Google Drive` installed as a Chrome web app).
- **Theme & UI Polish:** Added dark/light `QListWidget` and custom-tick checkbox styling, live-translated status counters, and lazy inactive-tab theme switching to eliminate UI freeze (`170/170` tests passing).

### 🚀 v1.8.2 Update — Newest Official Driver Links, In-App Catalog, Inactive Audio Filter & Parallel Scan

- **Newest-First Microsoft Catalog & Official Vendor/OEM Links:** Catalog URLs now open sorted newest-first (`scol=DateComputed&sdir=desc`); added per-driver **Official Vendor** and **OEM Support** buttons (Intel model queries, OEM-first Realtek Audio guidance, NVIDIA/AMD/Samsung/WD/Crucial/Logitech/Razer/Corsair/SteelSeries, and OEM-routed MediaTek/Qualcomm/Broadcom).
- **In-App Microsoft Catalog Lookup (`CatalogLookupDialog`):** Exact `SUBSYS` search with automatic generic chip fallback, version/date comparison (`Newer` / `Same` / `Older` / `Firmware (Blocked)`), and direct safe `.cab` install.
- **WUA Older-Version Guard:** Pending Windows Update drivers older than the installed driver are tagged **`(Older than installed)`** and left unchecked by default.
- **Deep CIM Inactive Audio & Offline iGPU Filter:** Uses active `AudioEndpoint` outputs, `Availability`, `CurrentHorizontalResolution`, `Present`, and `Code 22/24/45` so unused auxiliary audio (`AMD High Definition Audio`, etc.) and offline secondary iGPUs no longer trigger false warnings; added **`Hide unused audio & disabled`** toggle and synced reports/AI.
- **Parallel Full Scan & Forum/Discord Summary:** Runs independent scanners concurrently via `ThreadPoolExecutor`, plus a one-click anonymized **Copy Forum / Discord Summary** action in Export (`161/161` tests passing).

### 🛠️ v1.8.1 Patch — Compact Window & Scrollable Sidebar Fix

> **What I fixed:** After adding the 9th view (**App Uninstaller**) in `v1.8.0`, shrinking the window down toward `1040×690` could vertically crush sidebar buttons and clip parts of the **Overview** cards and **System AI Advisor** header on the right edge.

- **Scrollable Sidebar:** Wrapped `NAVIGATION` and `TOOLS & MODES` in a frameless `QScrollArea` with minimum button heights (`34 px`) while keeping the brand header and footer controls pinned — zero button squishing at any window height.
- **Responsive `Overview` Layout:** Made KPI cards, category breakdown bars, incident rows, and the **System AI Advisor** subtitle wrap cleanly with zero horizontal clipping at `1040×690`.
- **AV-Friendly PowerShell Cleanup:** Removed unnecessary **`-ExecutionPolicy Bypass`** and Base64 **`-EncodedCommand`** flags across all PowerShell callers to avoid behavioral false positives (e.g., Kaspersky/Defender) during WUA driver updates and OCR, locked in with a static regression test (`149/149` tests passing).

### 🎉 v1.8.0 Major Update — Driverless Ring 0 Mini Security Audit & Deep App Uninstaller

> **Hey! Why I built this major update:** Using WhyCrash on real PCs made two big needs obvious: 1) *"Are the `.sys` drivers loaded in Ring 0 actually registered with Windows and cryptographically signed, or is something hiding?"* 2) *"How do I clear out gigabytes of forgotten game/app leftovers, broken shortcuts, and dead firewall/registry entries without risking Windows?"* In **v1.8.0**, I built both with zero kernel drivers, zero `shell=True`, and fully reversible safety shields.

- **4-Layer Driverless Ring 0 Mini Security Audit:**
  - **Layer 1 — Cross-View Check + Microsoft-Spoofing Guard:** Compares modules loaded in memory (`psapi.EnumDeviceDrivers`, excluding `dump_*.sys` clones) against active SCM services. Because PE `CompanyName` metadata is unauthenticated, unregistered modules claiming `Microsoft Corporation` are only skipped when inside `System32`, present on disk, and cryptographically `signed`; spoofed or tampered modules float straight to the top.
  - **Layer 2 — Offline Signature Verification (`WinVerifyTrust` + Catalog):** Verifies 3rd-party drivers offline via embedded Authenticode first, then `SHA256`/`SHA1` Windows Catalog fallback (`Valid` / `Unsigned` / `Invalid`).
  - **Layer 3 — Lazy `SHA-256` & Hash-Only VirusTotal Lookup:** Computes a driver's `SHA-256` strictly on click for clipboard copy or read-only `virustotal.com/gui/file/<sha256>` lookup — never uploads files (safely disabled in Demo Mode).
  - **Layer 4 — Informational BYOVD / LOLDrivers Tagging:** Marks known low-level utility drivers (`RTCore64.sys`, `WinRing0x64.sys`, etc.) with a factual **BYOVD** badge without screaming false "virus!" alerts.
- **Upgraded `Kernel (Ring 0)` Tab:** **5 KPI cards**, **7 columns** (with **`Signature`**), **`Alerts / BYOVD`** filter, and **`Copy SHA-256`** / **`VirusTotal`** actions in the detail bar and context menu.
- **Plain-Language Boot Breakdown Banner:** Dynamic explanation strip in Hardware & Tools interpreting `BIOS POST` + `Windows Core` + `Post-Boot` (**EN / TR / ES**).
- **New 9th View — `App Uninstaller` (Deep Uninstall & Ghost/Orphan Leftover Cleaner):**
  - **Win32 / MSI / Store + Game Launchers:** Lists desktop & Store apps, detects **`Steam`**, **`Epic`**, **`Riot`**, **`EA`**, **`Ubisoft`**, **`GOG`**, **`Battle.net`** games and Chrome/Edge/Brave **`Web Apps`**, and adds a dedicated **`Games`** filter.
  - **6-Layer Leftover Scan:** After the official uninstaller *(with optional System Restore Point)*, scans `InstallLocation` + `AppData`/`LocalLow`/`ProgramData`/`Temp`, Registry (`Uninstall`, `Software\<App>`, `MuiCache`, `AppCompatFlags`), broken `.lnk` shortcuts, Startup (`Run`/`RunOnce`), Firewall rules, Scheduled Tasks, and orphan services.
  - **Ghost / Orphan Mode, General Forgotten Discovery & Custom Search:** Finds strictly verifiable dead pointers on mounted fixed drives, cross-checks Steam (`libraryfolders.vdf` + `appmanifest_*.acf`) and Epic (`.item`) manifests to uncover uninstalled game folders plus unmatched `Program Files`/`AppData`/`HKCU\Software` candidates, and supports custom search by name.
  - **Storage Deep-Link & Fully Localized Review Modal:** Jump from `Storage & Apps → Installed Apps` via **`Open in Uninstaller`**; grouped review modal with confidence badges, `Cancel`, and fully localized **EN / TR / ES** reasons.

**Safety Measures:**
- **Zero Kernel Drivers & Zero `shell=True`:** No `WinRing0`-style drivers that clash with anti-cheat or AV suites; every command runs without `shell=True`.
- **Cryptographic Microsoft-Spoofing Guard & Hash-Only VirusTotal:** Never blindly trusts unauthenticated PE metadata on unregistered modules, and never uploads files.
- **Double-Enforced Hard Blocklists:** `Windows`, `System32`, `DriverStore`, `Users\<any>\AppData\*`, `steamapps\common`, `SoftwareDistribution`, `RUXIM`, `ODBC`, `QtProject`, `HKLM\SYSTEM`, `HKLM\SOFTWARE\Microsoft`, and non-allowlisted registry values are blocked at both scan time and right before deletion.
- **Fully Reversible Cleanup:** Files, folders, and shortcuts move to the **Windows Recycle Bin (`FOF_ALLOWUNDO`)**; registry keys are automatically backed up to **UTF-16-LE `.reg`** files (`%LOCALAPPDATA%\WhyCrash\uninstall_backups`) before removal.
- **Smart Guards:** **Sibling-App Guard** (never deletes shared publisher roots), **generic/short token guard** (`< 4` chars), **mounted fixed-drive guard (`DRIVE_FIXED` — never flags unplugged USB drives)**, **`exit_code != 0` / cancel prompt**, **`PROTECTED`** warnings for runtimes/GPU drivers/`Microsoft Edge`/`EdgeWebView2`/Store inbox extensions, and `Documents`/`My Games`/`Saved Games` plus all **General Discovery** candidates **unchecked by default**.

### 🛠️ v1.7.2 Mini Update — BIOS POST Time (`FwPOSTTime`)

> **Why I added this:** Task Manager's *Last BIOS time* (e.g., `9.0 s`) and Windows Event 100's *Last Boot Time* (e.g., `100.3 s`) measure different stages of startup, which can look contradictory at first glance. This quick update surfaces **`BIOS POST`** right on the same line so the full timeline is crystal clear.

- **Read-Only `BIOS POST` Time (`FwPOSTTime`) & Clean Pill Breakdown:** Reads `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\FwPOSTTime` via pure `winreg` (no admin needed) and displays 3 color-coded pills (**`BIOS POST (Hardware)` · `Windows Core` · `Post-Boot (Apps)`**) at a glance without intrusive hover tooltips.
- **Legacy BIOS / VM Safe:** Gracefully omits the value when `FwPOSTTime` is absent or out of range.

### 🎉 What's New in v1.7.1 — Precision XML Diagnostics, Kernel (Ring 0) Inspector & 95-Rule KB

> **Why I built this:** Testing across real Windows PCs made three gaps obvious: separating hidden BSODs from real power loss in `Kernel-Power 41`, showing live GPU usage on AMD/Intel-only rigs without risky kernel drivers, and letting users clearly see which 3rd-party `.sys` drivers actually run in Ring 0. **v1.7.1** closes all three while keeping WhyCrash completely driverless and privacy-first.

- **Deep XML Precision Diagnostics (`Kernel-Power 41` & `WHEA-Logger`):** Extracts `<EventData>` XML to distinguish all four `Kernel-Power 41` causes (hidden BSOD / forced power button / sleep crash / genuine power loss) and surfaces `APIC ID`, `MCA Bank`, and `PCIe BDF` chips cleanly separated with ` · `.
- **New 8th View — `Kernel (Ring 0)` Driver Inspector:** Standalone read-only view listing active kernel-mode `.sys` drivers without admin (`advapi32` + `winreg` + `version.dll`). Includes 4 KPI cards, category filter, **`Hide Microsoft Windows drivers`** (with automatic `System32\drivers\<svc>.sys` path resolution and 23 core Windows inbox filters), 30+ hardware vendor auto-classification, full non-wrapping file paths, and double-click / context menu (`Open Location`, `Copy Path`, `Search Events`).
- **Factual Ring 0 Anomaly Flags:** Without screaming false "virus!" alerts, flags drivers running from **`Temp` / `AppData` / `Users` / `Downloads` / `$Recycle.Bin`**, **missing on disk**, or **lacking publisher metadata outside `System32`/`DriverStore`** at the top with `⚠`.
- **Boot Performance (`Event 100/101`), Battery Health & Wake Sources:** Adds threshold-colored boot time (`≥ 90s` critical, `≥ 45s` warning), top 5 slowdowns with explanation tooltip, laptop battery health (`%`, mWh, cycles), and cleaned `powercfg /waketimers` & `/lastwake` summaries.
- **AMD / Intel Live GPU Telemetry (`PDH` Fallback):** Falls back to driverless Windows `pdh.dll` GPU counters whenever NVIDIA `nvml.dll` is unavailable (temperature honestly shown as `N/A (Windows PDH)`).
- **95-Rule Audited Knowledge Base (`65 → 95`):** Adds Riot Vanguard (`vgk.sys`), EAC, BattlEye, FACEIT AC, Ricochet, DXGI `0x887A0005`, Intel Arc/UHD, `GameInput`, `dwm.exe`, `stornvme 129`, `disk 157`, `ntfs 98`, `USBXHCI`, `WHEA 17/18/46`, Modern Standby `506/507`, `TPM-WMI 1796/1801`, and smarter specificity matching.
- **Privacy-First Manual Update Checker:** Sidebar **`Check for Updates`** button connects to GitHub Releases *only when clicked* (never in the background), displaying localized release notes in crisp `Segoe UI` with the latest GitHub tag header.
- **Real-PC Bugfixes:** Removed false-positive overlay alerts triggered by `nvcontainer.exe`, plain `discord.exe`, and `msiafterburner.exe`; cleaned NT device paths in wake timers; fixed `DriverStore` path clipping; unified seconds & localized uptime units.

### 🎉 What's New in v1.7.0 — Hybrid Official Driver Command Center

> **Why I built this:** After a clean Windows install or during everyday use, figuring out which drivers are missing, outdated, or right for your specific laptop/motherboard shouldn't push anyone toward sketchy third-party "driver booster" apps. I rebuilt the **Drivers & GPU** tab into a safe, official-source-only **Driver Command Center** that guides both modern and legacy PCs clearly.

- **Missing Device & `HardwareID` Detection:** Surfaces driverless/errored devices (`Code 28` / `Code 1`) and `Microsoft Basic Display Adapter` at the top with a **`MISSING`** badge, vendor hints (`PCI` / `USB` / `HDAUDIO` / `INTELAUDIO` / `HID`), and one-click Hardware ID copy.
- **One-Click Official Windows Update (WUA) Driver Installer:** Scans and installs Microsoft-signed WHQL drivers via `Microsoft.Update.Session` (`Type='Driver'`) with optional **System Restore Point** creation, live progress, and reboot detection.
- **Laptop / Desktop System Profile & Allowlisted Vendor Tools:** Automatically identifies your laptop or motherboard model, opens the official vendor support page, and offers curated official tools (`Lenovo Vantage`, `Dell Command Update`, `Intel DSA`, `NVIDIA App`) via **`winget`**.
- **Essential (No-GPU) vs Full Driver Backup & Restore:** Exports 3rd-party `oem*.inf` drivers with `pnputil.exe` (with pre-calculated size estimate) and restores `.inf` packages from a folder.
- **Direct `.cab` / `.zip` Driver Package Installer (Drag & Drop):** Install Microsoft Update Catalog `.cab` or vendor `.zip` packages directly inside WhyCrash without manually extracting them.
- **Two-Step Catalog Search, Legacy Notice & Virtual Driver Filter:** Shows **Exact Match (`SUBSYS_...`)** and **Generic Chip Search** buttons alongside your OS (`Windows 10` / `Windows 11`) selection guide; displays a helpful vendor-support notice on 4+ year old platforms; exempts app-bundled virtual drivers (`NVIDIA Virtual Audio`, `TAP-Windows`, etc.) from false age-only `OUTDATED` alerts.
- **Reversible "Checked — Mark Up to Date" Verification:** Confirm healthy, error-free age warnings across **PnP drivers**, **GPU cards**, and **BIOS check notices** (`QSettings`-backed, isolated in Demo Mode, individually undoable or bulk resettable).

**Safety Measures:**
- **BIOS/UEFI Check-Only Lock:** Firmware/BIOS/UEFI updates are excluded in both Python and PowerShell WUA installers and blocked in `.cab`/`.zip` archives (`Class=Firmware` / UEFI `ClassGuid`).
- **Pre-Flight `.inf` HardwareID / OEM `SUBSYS` Shield:** Rejects mismatched OEM packages *before* invoking `pnputil.exe`.
- **Hardened Execution:** Zero `shell=True`, strict `_ALLOWED_WINGET_IDS` allowlist, zip-slip & 1 GB archive guards, UAC checks, and default-`No` trilingual (`EN`/`TR`/`ES`) confirmation popups before every mutating action.
- **Never Hides Real Issues:** Manual verifications are automatically bypassed the moment any error code, crash/event, missing/unsigned flag, or WUA firmware alert appears.

### 🛠️ v1.6.1 Mini Update — Modern NVMe 1.4 / 2.0 SMART Telemetry Fix

> **Why I released this mini update:** While testing WhyCrash across different laptops and desktop PCs, I noticed that modern NVMe 1.4/2.0 SSDs (**Samsung PM9C1a / PM991a / PM9B1, Micron 2400, Kioxia Exceria Plus G3, Kingston NV3 / Renegade, MLD M500**, etc.) were showing `—` for **Written (TBW), Errors, and Power-On Hours** while older NVMe 1.3 drives worked fine. I tracked down the IOCTL bug and fixed it.

- **NVMe 1.4 / 2.0 SMART Log Fix:** Fixed `IOCTL_STORAGE_QUERY_PROPERTY` (`Log Page 0x02`) to send `ProtocolDataRequestSubValue = 0` (lower 32-bit Log Page Offset per Microsoft `stornvme.sys`) first, keeping `0xFFFFFFFF` strictly as a legacy fallback; queries `StorageAdapterProtocolSpecificProperty (49)` then `(50)`, expands buffer headroom (`640` bytes) for aligned driver offsets, rejects all-zero stub payloads, and adds a `GENERIC_READ | GENERIC_WRITE` handle fallback for elevated OEM / Intel VMD / RST drivers.
- **Accurate NVMe Fallback Note (EN / TR / ES):** When an NVMe controller/RAID driver genuinely blocks extended SMART log access, the detail bar now shows an accurate NVMe notice instead of the misleading *"SATA SMART counters"* message.
- **SATA SSD ATA SMART Support (Administrator):** Added a read-only, driverless `SMART_RCV_DRIVE_DATA` + `IOCTL_ATA_PASS_THROUGH` reader for 2.5" SATA SSDs (**Kingston SA400, Samsung 860/870 EVO, Crucial MX/BX, WD/SanDisk, Intel**, etc.) with vendor-aware unit decoding (**Written TBW · Read · Wear % · Power Cycles · Unsafe Shutdowns · Temp · Power-On Hours**), plus a clear Administrator hint when run unprivileged.

### 🎉 What's New in v1.6.0

> **Why I built this update:** Even after fixing a crash or driver issue, old Windows `.dmp` files and past Event Log entries kept sitting in the list and lowering your Health Score. I built **v1.6.0** so you can safely clean up old history right inside WhyCrash — with confirmations, Recycle Bin safety, and optional `.evtx` backups — without hunting through system folders or risking Windows files.

- **Safe Crash Dump Deletion (Recycle Bin):** Delete the selected dump via the **BSOD & Minidump** inspector **`Delete`** button, the table **right-click menu**, or the **`Delete`** key. Local files move to the **Windows Recycle Bin** after confirmation and Health Score refreshes immediately. External (`[EXT]`) dumps are only removed from the list without touching the original file.
- **One-Click `Clean 30+ Days`:** Moves all local crash dumps older than 30 days (`Minidump`, `LiveKernelReports`, `CrashDumps`) to the Recycle Bin with one confirmation and instant re-analysis (with clean UAC relaunch guidance for system dump folders).
- **Safe Windows Event Log Reset (`System` / `Application` only):** The new **`Clear Logs...`** dialog in **Events** clears `System` and/or `Application` channels without affecting Windows files or drivers. Includes **`.evtx` backup enabled by default** (`Documents\WhyCrash_Backups`) and strictly **never touches the Windows `Security` audit log** (preventing AV/Defender alerts). Automatically rescans and refreshes Health Score afterward.
- **Inspector Layout Fix:** Switched the *Recommended Toolbox Checks* bar in both **BSOD** and **Events** tabs to a clean vertical layout so long localized buttons never push the `Delete` button off the right edge.

### 🎉 What's New in v1.5.2

- **Selected-Disk SMART Detail Bar (Always Visible):** Added a clean pill bar directly beneath **Disk & SMART Health** so users no longer have to hover — NVMe drives show **Read · Written · Spare (%) · Power Cycles · Unsafe Shutdowns · Readable Uptime**, while spinning HDDs show uptime and a clear one-line note.
- **Lightweight Disk `Refresh` Button:** Refreshes only physical disk SMART telemetry in the background without re-running Event Log/BSOD/driver scans.
- **Dark/Light & TR/EN/ES Polish:** Verified single-line layout, contrast, and full localization across Dark and Light themes in all three languages.
- **Mini Update — PDF Report, Privacy & Drag-and-Drop Fix:**
  - **Redesigned Vector PDF & Full Hardware/SMART Export:** Added a dark executive banner, category health progress bars, break-safe pagination, and **`Page X / Y`** headers/footers; `.md`, `.html`, `.pdf`, and `summary.json` now include the **10-column Disk & SMART table** (**Read · Written · Power-On Hours** + NVMe **Power Cycles / Unsafe Shutdowns / Spare %**), **RAM DDR/XMP/EXPO**, and **Security & Stability** flags.
  - **Strict Privacy & Active-Language Parity:** When anonymization is enabled, personal data and disk serial numbers are stripped across all 4 formats (`.md`, `.html`, `.pdf`, and `summary.json` inside `.zip`); all report labels strictly match the active UI language (EN/TR/ES).
  - **BSOD Photo & Window Drag-and-Drop Fix:** Fixed drag-and-drop in both standard and **Administrator** modes (Windows UIPI `WM_DROPFILES`), plus `Ctrl+V` clipboard paste and `.jfif` / `.tif` / `.tiff` support.
  - **Driver Health & False-Positive Fix:** Microsoft inbox (`2006-06-21`) and Intel chipset placeholder (`1970-01-01` / `1968-07-18`) drivers are no longer falsely flagged as `OUTDATED`; driver event cross-referencing now uses whole-word matching and filters out generic terms (`manager`, `register`, `client`, `local`, `core`, pure numbers, etc.) to eliminate false-positive `WARNING` badges on healthy drivers.

### 🎉 What's New in v1.5.1

- **Dedicated `Written` (TBW) Column in Disk & SMART Health:** Reads real lifetime bytes written (`DataUnitsWritten` from NVMe SMART Log Page `0x02`) straight from SSD firmware with zero guesswork and zero kernel drivers.
- **NVMe SMART Hover Tooltip & Report Support:** Hovering an NVMe row displays **Read · Written · Power Cycles · Unsafe Shutdowns**, and Markdown/HTML/PDF reports now include the `Written` column.
- **Why Do Mechanical HDDs Show `—`?** Spinning HDDs have no NAND flash cells (no wear `%` or TBW endurance counter) and consumer desktop SATA HDDs typically do not report lifetime write counters in firmware — WhyCrash shows `—` instead of fabricating estimates.

### 🎉 What's New in v1.5.0

- **Read-Only NTFS `$MFT` Disk Analyzer (`core/ntfs_mft.py`) + Parallel Fallback:** When elevated on NTFS volumes, WhyCrash reads `$MFT` directly (`GENERIC_READ` only) to index over a million files in seconds, seamlessly falling back to parallel `os.scandir` when unprivileged, non-NTFS, or blocked.
- **4-Sub-Tab Interactive Storage Workspace:** Live drive cards and scan-engine badge (`NTFS MFT` / `Fast Scan`) above **Summary & Chart**, **Folder Tree & Map** (lazy `QTreeView` with inline `%` bars, breadcrumb navigation, and pure `QPainter` squarified space map), **Largest Files & Types** (searchable Top 100 files + extension breakdown), and **Installed Apps**.
- **Reliable Explorer Reveal & `$` Metadata Toggle:** Upgraded *Show in Explorer* to Win32 `SHOpenFolderAndSelectItems` (handles spaces, commas, and Unicode paths cleanly) with read-only *Copy Path* and *Zoom Map Here*; `$`-prefixed NTFS metadata entries toggle cleanly with the Windows & System filter.
- **Driverless NVMe SMART Health Log Page `0x02`:** Direct `IOCTL_STORAGE_QUERY_PROPERTY` readout fills real `PowerOnHours`, `PercentageUsed` wear, and spare/critical health flags on NVMe SSDs (even without Admin on Windows 10/11, zero kernel drivers).
- **Dark Mode & Progress Polish:** Styled `QTreeView` and `QHeaderView` for seamless Dark Mode empty/filled tables, aligned `%` bars and date column width, and fixed the 32-bit progress signal overflow above 2 GiB.

### 🎉 What's New in v1.4.0

- **Storage & Applications (New 7th Tab):** Live drive cards with Windows `WM_DEVICECHANGE` USB plug/unplug detection, cancellable disk space analyzer (pure `QPainter` donut chart, 9 categories, top-25 folders, instant Windows/system toggle), and searchable/filterable installed applications table from `winreg`.
- **Driverless Live System Monitor:** Rolling 60-sample CPU/RAM/NVIDIA GPU sparklines using pure Win32 APIs (`GetSystemTimes`, `GlobalMemoryStatusEx`) and optional user-mode `nvml.dll` — avoiding kernel drivers (WinRing0 etc.) for anti-cheat and AV safety.
- **RAM XMP/EXPO, Security/Stability Flags & Startup Conflict Detector:** Detailed DDR/speed/voltage/XMP status; TPM 2.0, Secure Boot, VBS, Fast Startup, HAGS, Pagefile, and Crash Dump pills; and pure-Win32 detection for conflicting overlays, anti-cheat/tuning pairs, and duplicate antivirus suites.
- **Demo Mode Notice:** Interactive Demo Mode toggle now shows a clear simulated-data warning with a "Don't show this message again" checkbox.

### 🎉 What's New in v1.3.0

After `v1.2.0`, I wanted WhyCrash to go beyond reading logs — catching silent kernel resets, checking real hardware/disk health, and connecting diagnostics straight to safe built-in Windows repairs:

- **`LiveKernelReports` (`[LKR]`) Support:** When Windows silently recovers from a GPU reset (`0x141`, `0x117`, `0x193`, `0x1A8`) or USB3/WHEA hiccup without a full Blue Screen, it writes live dumps under `C:\Windows\LiveKernelReports\`. I added depth 1–2 scanning, a new **Dump Type** filter (`All / BSOD / Live Kernel / App Crashes`), lighter Health Score v2 weighting, and incident correlation — while keeping them out of the startup BSOD popup.
- **Hardware Profile, BIOS Age & Disk/SMART Health (New 6th Tab — Hardware & Tools):** Using native PowerShell/CIM with zero new dependencies, WhyCrash now reads CPU, RAM, motherboard, BIOS version/age (warning when >3 years old), and physical disk SMART metrics (temp, wear `%`, read/write errors, power-on hours). Warning/unhealthy disks affect System Stability, and disk serial numbers are stripped whenever anonymization is enabled.
- **Safe Diagnostic & Repair Toolbox + Smart Deep-Links:** I bundled 9 curated built-in Windows tools (`DISM /CheckHealth`, `sfc /verifyonly`, `chkdsk C: /scan`, `powercfg /sleepstudy`, `powercfg /batteryreport`, `sfc /scannow`, `DISM /RestoreHealth`, `ipconfig /flushdns`, and `mdsched.exe`) with a live UTF-16-LE-safe console, admin checks, and explicit confirmation prompts for repairs (never `shell=True`). Clicking a recommended check inside an Event, BSOD, or Incident jumps straight to and highlights that tool.
- **Incident Root-Cause AI & Holistic System AI Advisor:** The Incident modal can now synthesize its entire timeline, drivers, updates, and hardware profile into a single root-cause hypothesis. On Overview, the new **System AI Advisor** turns the full scan into an executive summary plus the top 3 prioritized safe next steps.
- **Scan History & "What Changed?" (Baseline Snapshot & Diff):** Each scan saves a lightweight, privacy-safe summary locally (no host/user/serial numbers). Click **Compare** in the top bar to see score/category deltas, new updates, changed driver versions, new/resolved incidents, new dumps, and disk SMART wear changes.
- **System Tray Sentinel (`--tray`) & Notifications:** Minimize to tray on close, optionally launch with Windows in tray mode, and receive desktop notifications whenever Live Sentinel detects new Critical events, BSODs, or `LiveKernelReports` dumps.
- **External `.evtx`, Custom Mute Rules, WER Summary & Support Bundle (`.zip`):**
  - Import exported `.evtx` files from another PC via picker or drag-and-drop (`[EXT]` tagged, skipped from local update correlation).
  - Mute harmless `Provider + Event ID` pairs permanently and recalculate Health Score v2 instantly.
  - Added a deduplicated **Recent App Crashes (WER)** summary from `Win32_ReliabilityRecords` (low-capped penalty strictly inside *Apps & Services* so occasional game crashes never tank your overall score).
  - Export a single anonymized **Support Bundle (`.zip`)** containing `report.html`, `report.md`, `report.pdf`, and `summary.json`.
- **Key Fixes & Architecture:**
  - Added an offline trilingual (`TR ↔ EN ↔ ES`) Windows Update title translator so switching UI languages updates cumulative, .NET, Defender, and MSRT update titles immediately.
  - Fixed the Demo Mode pending security update banner lingering after switching back to real scan mode.
  - Split `main_window.py` into clean modular tab widgets (`overview_tab.py`, `events_tab.py`, `bsod_tab.py`, `hardware_tools_tab.py`) and added a 22-test `unittest` suite under `tests/`.

### 🎉 What's New in v1.2.0

After `v1.1.0`, I gathered real-world feedback from friends and ran live tests on my own PC, then built the features that make WhyCrash far more practical day to day:

- **Incident Correlation Engine (Correlated Incidents):** Clusters scattered events and recent real Kernel BSODs (`<=30d`) that share a hardware/driver family or occur within `±15 min` into a single root-cause card showing **affected hardware**, **probable cause**, **confidence**, **status**, causes/fixes, and a clickable **Event Timeline** that jumps straight to the matching Event or BSOD row.
- **Health Score v2 (4 Sub-Categories + Recency Decay + Kernel vs. App Separation):** Old BSODs and dozens of medium warnings used to pin the score to `10/100`. I rebuilt the scoring engine:
  - Now displays **System Stability**, **Driver & Hardware**, **Network Health**, and **Apps & Services** sub-scores for a realistic picture.
  - Added recency decay (`>90d` old BSODs carry zero penalty).
  - **Key fix:** User-mode app crash dumps (`MDMP (User-Mode)` in `AppData\Local\CrashDumps`) are no longer penalized as real Kernel BSODs or `.sys` driver crashes — they only lightly affect *Apps & Services* (capped) and stay out of the *Kernel Crash Cluster*.
- **Dedicated Windows Updates Tab + 72h Impact Analysis:** Merges `Microsoft.Update.Session` history with `Get-HotFix`. Filter updates by **Security / Driver / Normal / Optional**, inspect **72h before vs. after** error counts (resolved & new errors), check pending updates asynchronously, and get a dismissible **Pending Security Update** banner on Overview when needed.
- **Unified Drivers & GPU Tab (NVIDIA / Intel / AMD):** Featured GPU cards show friendly driver versions (e.g. GeForce `582.78`), driver age, GPU crash/TDR count, and official vendor download links, paired with a searchable/filterable PnP driver inventory (**Problematic / Outdated / Unsigned / Healthy** + device class filter) and Device Manager error codes.
- **Date & Search Filters (Events & BSOD):** Added quick presets (`All / 24h / 7d / 30d / 90d / Custom Range`) to both tabs plus a search box on BSOD & Minidumps.
- **Startup New BSOD Notification:** Prompts with one-click inspection when a new real **Kernel BSOD** dump has appeared since your previous session (never spams you on first run).
- **UI & Report Upgrades:** Wrapped Overview in a `QScrollArea` so cards never squish on smaller windows, widened the sidebar so labels fit cleanly in all languages, and added category health scores, correlated incidents, and GPU summaries to HTML/Markdown/PDF exports.

### 🎉 What's New & Fixed in v1.1.0 (Major Update)

Following `v1.0.0`, I tested WhyCrash thoroughly on real Windows logs and crash dumps, fixed every bug I caught, and shipped the features I wanted most:

- **Full Spanish (`ES`) Support:** The entire UI, reports, all 65 KB entries, AI prompts, and offline raw event translator now run in **English (EN) / Turkish (TR) / Spanish (ES)** via the new sidebar language menu.
- **Strict AI Language Sync + UTF-8 Fix:** AI outputs strictly match your active UI language (`EN`, `TR`, or `ES`), even when raw OS logs are in another language. Fixed the SSE `ISO-8859-1` mojibake bug affecting Turkish characters, and cached AI outputs per `(finding_id, language)`.
- **Vector PDF Report Export:** Export clean, print-ready anonymized `.pdf` reports using PyQt6's built-in `QPrinter` + `QTextDocument` (zero extra dependencies or bloat).
- **Optional BYOK Cloud AI (OpenRouter & Gemini API):** Alongside local Ollama / LM Studio, you can connect **OpenRouter** or **Gemini API** with your own key.
  - Keys are stored locally per provider in `QSettings` and can be viewed, edited, or cleared anytime (**`✓ Saved`** / **Show** / **Clear**).
  - OpenRouter now performs real `/auth/key` verification and suggests live-verified free technical models (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free`, `prime-intellect/intellect-4:free`, etc.).
  - Switching to a cloud provider auto-enables anonymization and shows a clear privacy notice.
- **BSOD Photo Analyzer (Local Windows OCR + Optional Vision AI):** Drop a phone photo of a Blue Screen. Native `Windows.Media.Ocr` extracts the Stop Code and failed driver offline and matches the built-in KB (with editable text + *Re-match KB*). You can also send the photo to a Vision-capable LLM for a deeper breakdown.
- **Enhanced External `.dmp` Support, Drag & Drop & Auto WinDbg Installer:** Drag and drop a friend's `.dmp` file straight onto the window. External dumps get `[EXT]` badges, skip local Windows Update correlation, and do not penalize your local health score. If WinDbg (`cdb.exe`) is missing, WhyCrash can automatically install `Microsoft.WinDbg` via `winget` and immediately run `!analyze -v`.
- **65-Entry Audited Knowledge Base (34 → 65):** Added all **26 kernel BSOD** stop codes, **6 user-mode MDMP exceptions** (`0x80000003`, `0xC0000409`, `0xC0000005`, `0xC00000FD`, `0xC0000374`, `0xE0434352`), and real-world Windows Event rules. Fixed `volmgr 161` vs `162` (`161` = failed, `162` = succeeded), removed ambiguous short keywords (`141`, `117`), upgraded `match_bugcheck()` to exact-hex + longest-keyword priority, and added context-aware fallback steps for unmatched entries.
- **Offline Trilingual Raw Event Translation (`TR ↔ EN ↔ ES`):** Common OS Event Log messages (`6008`, `41`, `1001`, `1000`, `1002`, `7000`, `7009`, `7023`, `7038`, `20`, `1014`, `8193`, `1017`, `264`, `31`, `5`, etc.) are automatically translated offline to match your UI language, with a one-click **Original** toggle.

### Optional Local & Cloud AI Setup

#### 1. Local AI — Installing Ollama & Recommended Models (Default · 100% Offline)

Open PowerShell or Windows Terminal and run:

```powershell
winget install Ollama.Ollama
```

Or download the installer directly from [ollama.com/download](https://ollama.com/download). Verify the installation:

```powershell
ollama --version
```

> If `ollama` isn't recognized right after installing, close and reopen PowerShell so `PATH` refreshes.

Recommended models depending on your hardware:

| Model | Approx. Size | Pull Command | Best For |
| :--- | :---: | :--- | :--- |
| **`qwen2.5:3b`** | ~2.0 GB | `ollama pull qwen2.5:3b` | **Best lightweight starting point.** Fast and balanced in EN/TR/ES. |
| **`gemma3:4b`** | ~3.3 GB | `ollama pull gemma3:4b` | Smooth, clear explanations with 4–6 GB VRAM / 8–16 GB RAM. |
| **`qwen2.5vl:3b`** | ~3.2 GB | `ollama pull qwen2.5vl:3b` | Local **Vision model for BSOD photo analysis**. |
| **`qwen2.5:7b`** | ~4.7 GB | `ollama pull qwen2.5:7b` | Deeper root-cause analysis with 8 GB+ VRAM or 16 GB+ RAM. |

After pulling a model, open **AI Settings** → **Ollama** in the sidebar and click **Verify & Load Models**.

> **Using LM Studio?** Start the server from the **Local Server** tab (default `http://localhost:1234/v1`) and pick **LM Studio** inside WhyCrash.

#### 2. Optional Cloud AI (BYOK) — How to Get Your API Keys

If you don't have a strong local GPU or prefer cloud models, you can plug in your own API key. Keys are stored only on your PC inside Windows `QSettings` (editable/clearable anytime), and prompt anonymization stays enabled by default.

##### Google Gemini API (Google AI Studio)
1. Go to [aistudio.google.com/apikey](https://aistudio.google.com/apikey) and sign in with your Google account.
2. Click **Create API key**, generate a key, and copy it.
3. In WhyCrash, go to **AI Settings** → **Gemini API (Cloud · BYOK)**.
4. Paste the key into **API Key** and click **Verify & Load Models**.
5. Pick a recommended model (`gemini-3.6-flash`, `gemini-3.5-flash-lite`, or `gemini-2.5-flash`) and click **Save**. *(Supports both text and BSOD photo Vision analysis.)*

##### OpenRouter
1. Go to [openrouter.ai/keys](https://openrouter.ai/keys) and sign in.
2. Click **Create Key**, generate an API key, and copy it.
3. In WhyCrash, go to **AI Settings** → **OpenRouter (Cloud · BYOK)**.
4. Paste the key into **API Key** and click **Verify & Load Models** (verified live against `/auth/key`).
5. Pick a live free technical model (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free`, etc.) and click **Save**.

### Downloads & Integrity

- **GitHub Releases:** [Releases page](https://github.com/f0rlinux-git/WhyCrash/releases)
- **SHA-256 (`WhyCrash.exe` v2.0.0):**
```text
5b1af931bf4db3e3232427ef00648f0f29861ee36a97832037dc0401a83e67b4
```
> Unsigned PyInstaller `.exe` builds can occasionally trigger false-positive warnings in Windows Defender. Verify with `Get-FileHash .\WhyCrash.exe -Algorithm SHA256` or run from source (`pip install -r requirements.txt && python main.py`).

---

<a id="espanol"></a>
## 🇪🇸 Español

Creé **WhyCrash** para que no tengas que buscar entre decenas de registros crípticos como `Kernel-Power 41`, `0x00000116` o `BugCheck 1001` en el Visor de eventos de Windows cada vez que tu PC se reinicia o muestra una pantalla azul. Todo aparece en una sola pantalla y en lenguaje claro (**Inglés, Turco y Español**).

Por defecto, todo funciona de forma local en tu equipo sin telemetría. Los proveedores de IA en la nube (OpenRouter / Gemini API) son totalmente opcionales (BYOK — usa tu propia clave) y solo envían texto anonimizado cuando tú lo activas.

### 🚀 Gran Actualización v2.0.0 — Radar de Red, LatencyMon-Lite, Caja Negra, Línea de Tiempo, Certificado de Salud, Guía y UI Adaptable

- **🌐 Radar de Red / Causa de Lag y Gestión de Energía:** Velocidad del adaptador, puerta de enlace, **EEE** y ahorro de energía, reinicios **`Evento 27 / 5002 / 5005 / 10400`** (7d/30d); **ping doble línea `IcmpSendEcho`** (puerta de enlace vs. `1.1.1.1`, jitter/pérdida % y diagnóstico local vs. ISP); **Modern Standby (`S0`) vs. `S3`**, plan de energía, **PCIe ASPM** y **suspensión selectiva USB**.
- **⚡ LatencyMon-Lite sin Drivers y Estabilidad Gaming:** Contadores PDH sin drivers (**`% DPC Time`**, **`% Interrupt Time`**, **Hard Page Faults/s**, **`NtQueryTimerResolution` (`ms`)**) y proceso pico; canal de RAM (**Single/Dual**), **MPO**, **GPU TDR (`TdrDelay`)**, **Resizable BAR** y **`Evento 37`**.
- **🖤 Caja Negra de 60 s y Detective de Módulos de Fallo:** Búfer en memoria sin escrituras en disco (congelación automática en eventos críticos + captura manual); análisis de `nvwgf2umx.dll`, `vcruntime140.dll`, `d3d11.dll`, `vgk.sys`, `0xc0000005`, etc., con enlaces directos al **Centro de Apps**.
- **📈 Línea de Tiempo Unificada y 🏅 Certificado de Salud del PC (PNG / PDF):** Combina actualizaciones, drivers, BSOD, `LiveKernelReports`, WHEA, WER y reinicios de red en un gráfico de **doble carril (7d/30d)** con pistas de causalidad de 48 h y exportación anónima en **PNG / PDF**.
- **❓ Guía Integrada Trilingüe y 🔔 Alertas Inteligentes en Bandeja:** Glosario buscable de **20 temas** (**EN / TR / ES**) en **`? Guía — ¿Qué es cada cosa?`**; alertas con salto directo para **`WHEA` → Eventos**, **`LKR/GPU TDR` → BSOD** y **`SMART` (>=60 °C) → Hardware**.
- **🛡️ Etiqueta Neutral `Seguridad del Sistema: 5/5`:** Renombrado a **`Seguridad del Sistema:` / `Seguridad: 5/5 Listo`** (compatibilidad con FACEIT AC / Vanguard solo en tooltips).
- **⚡ Centro de Apps 53× Más Rápido y Soporte para Portátiles:** Cambio al Centro de Apps de `~1.715 ms` a **`~20–32 ms`**; **`FlowLayout`**, tamaño mínimo `860×540` y barra lateral adaptable (`224/256 px`) sin desbordamiento en **`1280×720` / `1366×768` (125–150% DPI)** (`210/210` pruebas).

### 🛠️ Parche v1.9.1 — Cola `winget` Resiliente, Guía de Usuario Normal y Reintento Automático

- **VPN / Red al Final de la Cola:** Mueve automáticamente paquetes que desconectan DNS/red (`Cloudflare.Warp`, `Tailscale`, `WireGuard`, `OpenVPN Connect`, `Proton VPN`, `Mullvad VPN`, etc.) al final de la cola.
- **`--source winget`, Códigos `3010`/`1641` y Reintento de Red:** Evita errores innecesarios de `msstore`, marca `3010`/`1641` como **`Completado (Requiere reinicio)`**, espera 5s y reintenta una vez ante errores temporales (`0x80072ee7`/`12007`), y corrige mojibake de WinHTTP.
- **Guía Clara para Paquetes de Usuario:** Marca paquetes bloqueados en modo Administrador (`uv`, `MinGit`, etc.) como **`Requiere usuario normal`** con pasos claros y **`Copiar comando de usuario`**.
- **Logs por Fila y `Reintentar fallidas`:** Filtra la salida haciendo clic en cada fila y reintenta solo los elementos fallidos (`171/171` pruebas).

### 🎉 Gran Actualización v1.9.0 — Centro de Apps (Instalar • Actualizar • Desinstalar)

- **Instalación Masiva Post-Formateo (`Instalar`):** Catálogo con **138 apps oficiales verificadas de `winget`**, 10 categorías y 6 paquetes rápidos (*PC Nuevo, Gaming, Desarrollador, Estudio y Oficina, Creador, Runtimes del Sistema*), búsqueda en vivo de `winget`, cola silenciosa cancelable (`AppQueueDialog`) y copia de script PowerShell.
- **Respaldo y Restauración de Perfiles (`.json`):** Exporta tus apps instaladas sin datos personales (sin usuario, equipo ni rutas locales) y arrastra el `.json` sobre WhyCrash tras reinstalar Windows (compatible también con `winget export`).
- **Actualizaciones Masivas (`Actualizar`) y Desinstalador Integrado (`Desinstalar`):** Escáner/actualizador `winget upgrade` junto al Desinstalador Profundo de 6 capas dentro de una sola vista **Centro de Apps**.
- **Detección Mejorada de Apps Instaladas:** Normaliza sufijos `.EXE`/`.MSI` y de idioma (p. ej. `Mozilla.Thunderbird.tr`) con respaldo conservador en el Registro de Windows para apps fuera de `winget` (p. ej. `Google Drive`).
- **Mejoras de Tema e Interfaz:** Estilos oscuro/claro para `QListWidget` y casillas con marca personalizada, traducción en vivo de contadores y cambio de tema diferido para pestañas ocultas (`170/170` pruebas).

### 🚀 Actualización v1.8.2 — Enlaces Oficiales Recientes, Catálogo Integrado, Filtro de Audio Inactivo y Escaneo Paralelo

- **Microsoft Catalog por Fecha y Enlaces Oficiales:** Búsquedas ordenadas del más reciente al más antiguo (`scol=DateComputed&sdir=desc`) y botones por controlador de **Fabricante Oficial** / **Soporte OEM**.
- **Catálogo Integrado (`CatalogLookupDialog`):** Coincidencia exacta `SUBSYS` con respaldo genérico, comparación de versión/fecha e instalación segura de paquetes `.cab` oficiales.
- **Protección WUA contra Versiones Antiguas:** Paquetes pendientes más antiguos que el instalado se marcan y quedan desmarcados por defecto.
- **Filtro CIM de Audio Inactivo y GPU Secundaria:** Usa `AudioEndpoint`, `Availability`, `CurrentHorizontalResolution`, `Present` y códigos `22/24/45` para evitar falsas alertas en audio auxiliar/iGPU sin pantalla, con opción **`Ocultar audio inactivo y deshabilitados`** y sincronización con informes/IA.
- **Escaneo Paralelo y Resumen Foro/Discord:** `ThreadPoolExecutor` en `FullScanWorker` y copia anonimizada en un clic desde Exportar (`161/161` pruebas).

### 🛠️ Parche v1.8.1 — Ventana Compacta y Barra Lateral Desplazable

> **Qué corregí:** Tras añadir la 9.ª vista (**Desinstalador**) en `v1.8.0`, al reducir la ventana hacia `1040×690` los botones de la barra lateral se aplastaban verticalmente y parte de **Resumen** / **Asesor IA** se recortaba a la derecha.

- **Barra Lateral Desplazable:** `NAVEGACIÓN` y `HERRAMIENTAS Y MODOS` ahora viven dentro de un `QScrollArea` sin borde con altura mínima de botón (`34 px`), manteniendo fijos la cabecera y los controles inferiores.
- **Diseño Responsivo en `Resumen`:** Tarjetas KPI, barras de categoría, incidentes y subtítulo del **Asesor IA** se adaptan sin recorte horizontal en `1040×690`.
- **Limpieza PowerShell Compatible con Antivirus:** Eliminé las banderas innecesarias **`-ExecutionPolicy Bypass`** y **`-EncodedCommand`** (Base64) en todas las llamadas PowerShell para evitar falsos positivos en Kaspersky/Defender durante actualizaciones WUA y OCR, con prueba estática de regresión (`149/149` pruebas).

### 🎉 Gran Actualización v1.8.0 — Mini Auditoría de Seguridad Ring 0 Sin Drivers y Desinstalador Profundo

> **¡Hola! ¿Por qué preparé esta gran actualización?** Al usar WhyCrash en equipos reales surgieron dos necesidades muy claras: 1) *"¿Los controladores `.sys` cargados en Ring 0 están realmente registrados en Windows y firmados digitalmente?"* 2) *"¿Cómo limpio gigabytes de restos de juegos y programas olvidados, accesos directos rotos y reglas muertas de firewall o registro sin dañar Windows?"* En **v1.8.0** añadí ambas funciones sin drivers de kernel, con cero `shell=True` y protección totalmente reversible.

- **Mini Auditoría de Seguridad Ring 0 de 4 Capas (Sin Drivers):**
  - **Capa 1 — Cruce Memoria vs. SCM + Escudo Anti-Suplantación de Microsoft:** Compara los módulos en memoria (`psapi.EnumDeviceDrivers`, excluyendo `dump_*.sys`) con los servicios SCM activos. Como `CompanyName` en el PE puede falsificarse, los módulos no registrados que afirmen ser de `Microsoft Corporation` solo se omiten si están en `System32`, existen en disco y tienen firma `signed` válida.
  - **Capa 2 — Verificación Offline de Firmas (`WinVerifyTrust` + Catálogo):** Comprueba drivers de terceros sin conexión vía Authenticode y respaldo del catálogo `SHA256`/`SHA1` (`Válida` / `Sin firma` / `Inválida`).
  - **Capa 3 — `SHA-256` Bajo Demanda y VirusTotal Solo por Hash:** Calcula `SHA-256` únicamente al hacer clic y abre `virustotal.com/gui/file/<sha256>` sin subir ningún archivo.
  - **Capa 4 — Etiqueta Informativa BYOVD / LOLDrivers:** Marca utilidades de bajo nivel conocidas (`RTCore64.sys`, `WinRing0x64.sys`, etc.) con insignia **BYOVD** objetiva, sin falsas alarmas de "virus".
- **Pestaña `Kernel (Ring 0)` Renovada:** **5 tarjetas KPI**, **7 columnas** (con **`Firma`**), filtro **`Alertas / BYOVD`** y acciones **`Copiar SHA-256`** / **`VirusTotal`**.
- **Explicación Dinámica del Arranque:** Franja clara en Hardware y Herramientas que interpreta `BIOS POST` + `Windows Base` + `Post-arranque` (**EN / TR / ES**).
- **Nueva 9.ª Vista — `Desinstalador` (Desinstalación Profunda y Restos Fantasma):**
  - **Win32 / MSI / Store + Lanzadores:** Detecta juegos de **`Steam`**, **`Epic`**, **`Riot`**, **`EA`**, **`Ubisoft`**, **`GOG`**, **`Battle.net`** y **`Apps Web`** con filtro **`Juegos`**.
  - **Escaneo de 6 Capas:** Tras el desinstalador oficial *(con Punto de Restauración opcional)* revisa `InstallLocation` + `AppData`/`LocalLow`/`ProgramData`/`Temp`, Registro (`Uninstall`, `Software\<App>`, `MuiCache`, `AppCompatFlags`), `.lnk` rotos, Inicio, Firewall, Tareas y servicios huérfanos.
  - **Modo Fantasma, Descubrimiento General y Búsqueda Manual:** Detecta punteros muertos verificables en discos fijos, cruza manifiestos de Steam y Epic para hallar juegos olvidados más carpetas/claves sin coincidencia y permite buscar apps/juegos por nombre.
  - **Acceso Directo desde Almacenamiento y Modal Traducido:** Botón **`Abrir en Desinstalador`** desde `Almacenamiento y Apps`; ventana **`Revisar Restos`** traducida al 100% en **EN / TR / ES**.

**Medidas de Seguridad:**
- **Cero Drivers de Kernel y Cero `shell=True`:** Sin `WinRing0` (compatible con anti-cheat/antivirus) y cero ejecuciones con `shell=True`.
- **Escudo Anti-Suplantación y VirusTotal Sin Subidas:** No confía en metadatos PE sin firma y nunca sube archivos.
- **Listas de Bloqueo Dobles:** Bloquea `Windows`, `System32`, `DriverStore`, `Users\<cualquiera>\AppData\*`, `steamapps\common`, `SoftwareDistribution`, `RUXIM`, `ODBC`, `QtProject`, `HKLM\SYSTEM` y `HKLM\SOFTWARE\Microsoft` tanto al escanear como antes de borrar.
- **Limpieza 100% Reversible:** Archivos/carpetas/accesos directos van a la **Papelera de reciclaje (`FOF_ALLOWUNDO`)** y las claves del registro se respaldan primero en **`.reg` UTF-16-LE** (`%LOCALAPPDATA%\WhyCrash\uninstall_backups`).
- **Protecciones Adicionales:** Escudo de apps hermanas del mismo editor, filtro de tokens genéricos (`< 4` caracteres), solo discos fijos montados (`DRIVE_FIXED`), aviso si el desinstalador se cancela (`exit_code != 0`), etiqueta **`PROTEGIDA`** para runtimes/`Microsoft Edge`/`EdgeWebView2`, y `Documentos`/`My Games` más candidatos generales **desmarcados por defecto**.

### 🛠️ v1.7.2 Mini Actualización — Tiempo BIOS POST (`FwPOSTTime`)

> **¿Por qué añadí esto?** El *Último tiempo de BIOS* del Administrador de tareas (p. ej. `9.0 s`) y el *Tiempo de arranque* del Evento 100 de Windows (p. ej. `100.3 s`) miden etapas distintas y podían parecer contradictorios. Esta mini actualización muestra **`BIOS POST`** en la misma línea para ver todo con claridad.

- **Tiempo `BIOS POST` (`FwPOSTTime`) y Etiquetas Claras:** Lee `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\FwPOSTTime` mediante `winreg` (sin administrador) y muestra 3 etiquetas de color (**`BIOS POST (Hardware)` · `Windows Base` · `Post-arranque (Apps)`**) a primera vista, sin tooltips molestos.
- **Seguro en BIOS Antiguos / VMs:** Se oculta limpiamente si `FwPOSTTime` no existe o está fuera de rango.

### 🎉 Novedades en v1.7.1 — Diagnóstico XML Preciso, Inspector Kernel (Ring 0) y Base de 95 Reglas

> **¿Por qué hice esta actualización?** Al probar en equipos reales aparecieron tres necesidades claras: distinguir un BSOD oculto de un corte eléctrico real en `Kernel-Power 41`, mostrar actividad de GPU en vivo en PCs AMD/Intel sin drivers de kernel y ver con claridad qué controladores `.sys` de terceros corren en Ring 0. **v1.7.1** resuelve las tres manteniendo WhyCrash 100% libre de drivers y centrado en la privacidad.

- **Diagnóstico XML Profundo (`Kernel-Power 41` y `WHEA-Logger`):** Lee `<EventData>` XML para distinguir las 4 causas de `Kernel-Power 41` (BSOD oculto / botón de apagado / fallo en suspensión / corte eléctrico real) y muestra chips `APIC ID`, `MCA Bank` y `PCIe BDF` separados con ` · `.
- **Nueva 8.ª Vista — Inspector `Kernel (Ring 0)`:** Página independiente de solo lectura con controladores `.sys` activos sin necesidad de administrador (`advapi32` + `winreg` + `version.dll`). Incluye 4 tarjetas KPI, filtro por categoría, **`Ocultar drivers de Microsoft Windows`** (con resolución automática de `System32\drivers\<svc>.sys` y 23 servicios core), clasificación automática de 30+ fabricantes de hardware, rutas completas sin recortar y menú contextual/doble clic (`Abrir ubicación`, `Copiar ruta`, `Buscar en Eventos`).
- **Indicadores Objetivos de Anomalías Ring 0:** Sin falsas alarmas de "virus", resalta con `⚠` arriba del todo controladores en **`Temp` / `AppData` / `Users` / `Downloads` / `$Recycle.Bin`**, **ausentes en disco** o **sin fabricante fuera de `System32`/`DriverStore`**.
- **Rendimiento de Arranque (`Evento 100/101`), Batería y Activación:** Añade tiempo de arranque con color por umbral (`≥ 90s` crítico, `≥ 45s` aviso), top 5 retrasos con tooltip, salud de batería en portátiles (`%`, mWh, ciclos) y resúmenes limpios de `powercfg /waketimers` y `/lastwake`.
- **Telemetría GPU AMD / Intel (`PDH` Fallback):** Usa contadores nativos `pdh.dll` sin drivers ni PowerShell cuando no existe `nvml.dll` (temperatura mostrada honestamente como `N/D (Windows PDH)`).
- **Base de Conocimientos de 95 Reglas (`65 → 95`):** Suma Riot Vanguard (`vgk.sys`), EAC, BattlEye, FACEIT AC, Ricochet, DXGI `0x887A0005`, Intel Arc/UHD, `GameInput`, `dwm.exe`, `stornvme 129`, `disk 157`, `ntfs 98`, `USBXHCI`, `WHEA 17/18/46`, Modern Standby `506/507`, `TPM-WMI 1796/1801` y mejor selección por especificidad.
- **Comprobador Manual de Actualizaciones (Privacidad Primero):** Botón **`Buscar actualizaciones`** que consulta GitHub Releases *solo al pulsar*, mostrando notas traducidas en `Segoe UI` con la última versión en GitHub.
- **Correcciones Reales:** Se eliminaron falsos positivos de overlay por `nvcontainer.exe`, `discord.exe` normal y `msiafterburner.exe`; se limpiaron rutas NT en temporizadores; se corrigió el recorte en `DriverStore` y se unificaron unidades de tiempo.

### 🎉 Novedades en v1.7.0 — Centro Oficial Híbrido de Controladores

> **¿Por qué hice esta actualización?** Tras formatear o en el uso diario, encontrar qué controladores faltan o cuáles corresponden exactamente a tu portátil/placa base no debería empujarte a programas de terceros riesgosos. Rediseñé la pestaña **Controladores y GPU** en un **Centro de Controladores** que trabaja solo con fuentes oficiales y diferencia claramente entre equipos modernos y veteranos.

- **Detección de Dispositivos Sin Controlador y `HardwareID`:** Muestra dispositivos con error (`Code 28` / `Code 1`) y `Microsoft Basic Display Adapter` arriba del todo como **`FALTA`**, con pista de fabricante (`PCI` / `USB` / `HDAUDIO` / `INTELAUDIO` / `HID`) y copia rápida del ID.
- **Instalador Oficial de Windows Update (WUA) en un Clic:** Busca e instala controladores WHQL firmados por Microsoft mediante `Microsoft.Update.Session` (`Type='Driver'`) con **Punto de Restauración** opcional.
- **Perfil de Sistema (Portátil / Escritorio) y Herramientas Oficiales:** Detecta tu marca/modelo, abre su página oficial de soporte e incluye utilidades verificadas (`Lenovo Vantage`, `Dell Command Update`, `Intel DSA`, `NVIDIA App`) mediante **`winget`**.
- **Respaldo Esencial (Sin GPU) / Completo y Restauración:** Exporta controladores de terceros (`pnputil.exe`) con tamaño estimado y restaura carpetas `.inf`.
- **Instalador Directo de Paquetes `.cab` / `.zip` (Arrastrar y Soltar):** Instala paquetes de Microsoft Catalog o del fabricante sin extraerlos manualmente.
- **Búsqueda en Dos Pasos en Catalog, Aviso de Equipo Veterano y Filtro Virtual:** Botones de **Coincidencia exacta (`SUBSYS_...`)** y **Chip genérico** con guía de `Windows 10` / `Windows 11`; nota informativa para placas de 4+ años y exclusión de drivers virtuales (`NVIDIA Virtual Audio`, `TAP-Windows`) de falsas alertas por edad.
- **Confirmación Reversible "Revisado — Marcar al día":** Permite confirmar avisos solo por edad en **PnP**, **GPU** y **BIOS** (reversible y con botón para restablecer todo; aislado en Modo Demo).

**Medidas de Seguridad:**
- **BIOS/UEFI Solo Comprobación:** Nunca instala firmware automáticamente (bloqueado en Python, PowerShell y archivos `.inf` `Class=Firmware` / UEFI `ClassGuid`).
- **Escudo Previo `.inf` HardwareID / OEM `SUBSYS`:** Bloquea paquetes de otro fabricante *antes* de llamar a `pnputil.exe`.
- **Ejecución Segura:** Cero `shell=True`, lista blanca `_ALLOWED_WINGET_IDS`, protección zip-slip y límite de 1 GB, verificación UAC y confirmaciones trilingües (`EN`/`TR`/`ES`) con **No** por defecto.
- **Nunca Oculta Errores Reales:** Cualquier código de error, fallo, falta de firma o alerta de firmware en WUA anula automáticamente la confirmación manual.

### 🛠️ v1.6.1 Mini Actualización — Corrección SMART para NVMe 1.4 / 2.0 Modernos

> **¿Por qué lancé esta mini actualización?** Al probar WhyCrash en distintos portátiles y PCs de escritorio noté que los SSD NVMe 1.4/2.0 modernos (**Samsung PM9C1a / PM991a / PM9B1, Micron 2400, Kioxia Exceria Plus G3, Kingston NV3 / Renegade, MLD M500**, etc.) mostraban `—` en **Escrito (TBW), Errores y Horas encendido**, mientras que los NVMe 1.3 antiguos sí funcionaban. Encontré el fallo en el IOCTL y lo corregí.

- **Corrección de lectura NVMe 1.4 / 2.0 SMART:** Se corrigió `IOCTL_STORAGE_QUERY_PROPERTY` (`Log Page 0x02`) para enviar primero `ProtocolDataRequestSubValue = 0` (desplazamiento inicial según `stornvme.sys` de Microsoft), manteniendo `0xFFFFFFFF` solo como respaldo; consulta `(49)` y luego `(50)`, amplía el búfer (`640` bytes) para desplazamientos alineados, descarta respuestas vacías de ceros y añade respaldo `GENERIC_READ | GENERIC_WRITE` para controladores OEM / Intel VMD / RST.
- **Nota correcta para NVMe (ES / EN / TR):** Si un controlador NVMe/Intel VMD/RAID impide leer el registro extendido, la barra de detalle ahora muestra el aviso correcto de NVMe en lugar del mensaje confuso de *"Contadores SATA SMART"*.
- **Soporte ATA SMART para SSD SATA (Administrador):** Se añadió un lector de solo lectura y sin controladores (`SMART_RCV_DRIVE_DATA` + respaldo `IOCTL_ATA_PASS_THROUGH`) para SSD SATA de 2.5" (**Kingston SA400, Samsung 860/870 EVO, Crucial MX/BX, WD/SanDisk, Intel**, etc.) con conversión de unidades por fabricante (**Escrito TBW · Leído · Desgaste % · Encendidos · Apagados inseguros · Temp · Horas**) y aviso claro para ejecutar como Administrador cuando falta elevación.

### 🎉 Novedades en v1.6.0

> **¿Por qué lancé esta actualización?** Incluso después de solucionar un fallo o un controlador, los volcados `.dmp` antiguos y los registros pasados seguían ocupando la lista y bajando tu puntuación de salud. Creé **v1.6.0** para que puedas limpiar el historial antiguo directamente desde WhyCrash de forma segura — con confirmación, Papelera de reciclaje y copias `.evtx` opcionales — sin tocar carpetas del sistema ni dañar Windows.

- **Eliminación Segura de Volcados (Papelera de reciclaje):** Elimina el volcado seleccionado desde el botón **`Eliminar`** del inspector, el **menú de clic derecho** en la tabla o la tecla **`Supr` (`Delete`)**. Los archivos locales se envían a la **Papelera de reciclaje** tras confirmar y la puntuación se recalcula al instante. Los volcados externos (`[EXT]`) solo se quitan de la lista sin tocar el archivo original.
- **`Limpiar +30 días` con un clic:** Envía a la Papelera todos los volcados locales con más de 30 días (`Minidump`, `LiveKernelReports`, `CrashDumps`) tras confirmación y actualiza la puntuación al momento (con aviso UAC si se requieren permisos de Administrador).
- **Limpieza Segura de Registros de Windows (`System` / `Application`):** El nuevo diálogo **`Limpiar registros...`** en **Eventos** vacía `System` y/o `Application` sin afectar archivos ni controladores. Incluye **copia `.evtx` activada por defecto** (`Documentos\WhyCrash_Backups`) y **nunca toca el registro `Security`** (evita alertas de antivirus/Defender). Tras limpiar, el análisis y la puntuación se actualizan automáticamente.
- **Corrección de diseño del inspector:** La barra de *Controles recomendados* en **BSOD** y **Eventos** ahora usa diseño vertical para que los botones largos nunca desplacen el botón `Eliminar` fuera de la pantalla.

### 🎉 Novedades en v1.5.2

- **Barra de Detalle SMART del Disco Seleccionado:** Nueva barra de insignias justo debajo de **Salud de Disco y SMART** para ver sin pasar el cursor **Leído · Escrito · Reserva (%) · Encendidos · Apagados inseguros · Tiempo activo** en NVMe, y el tiempo activo junto a una nota clara en HDD mecánicos.
- **Botón ligero `Actualizar` para discos:** Refresca únicamente la telemetría SMART de los discos en segundo plano sin repetir todo el análisis de eventos/BSOD.
- **Pulido Oscuro/Claro y TR/EN/ES:** Diseño en una sola línea, contraste y traducciones verificados en ambos temas y los tres idiomas.
- **Mini actualización — Reporte PDF, Privacidad y Arrastrar/Soltar:**
  - **PDF Vectorial Rediseñado y Hardware/SMART Completo:** Nuevo encabezado oscuro, barras de progreso de salud, paginación sin cortes y encabezados/pies **`Página X / Y`**; `.md`, `.html`, `.pdf` y `summary.json` incluyen ahora la **tabla de 10 columnas de Disco y SMART** (**Leído · Escrito · Horas encendido** + detalles NVMe), **RAM DDR/XMP/EXPO** e indicadores de **Seguridad y Estabilidad**.
  - **Privacidad Estricta e Idioma Activo:** Al activar la anonimización se ocultan datos personales y números de serie en los 4 formatos (`.md`, `.html`, `.pdf` y `summary.json` dentro del `.zip`); todas las etiquetas coinciden con el idioma activo (ES/EN/TR).
  - **Corrección de Arrastrar y Soltar (BSOD Foto y Ventana):** Corregido tanto en modo normal como **Administrador** (`WM_DROPFILES` / UIPI), con pegado por `Ctrl+V` y soporte para `.jfif` / `.tif` / `.tiff`.
  - **Salud de Controladores y Corrección de Falsos Positivos:** Los controladores integrados de Microsoft (`2006-06-21`) y marcadores Intel Chipset (`1970-01-01` / `1968-07-18`) ya no se marcan como `ANTIGUO`; el cruce de eventos usa coincidencia por palabra completa y filtra términos genéricos (`manager`, `register`, `client`, `local`, `core`, números, etc.) para evitar falsos positivos de `ADVERTENCIA`.

### 🎉 Novedades en v1.5.1

- **Nueva columna `Escrito` (TBW) en Salud de Disco y SMART:** Muestra los bytes escritos reales (`DataUnitsWritten` desde NVMe SMART Log Page `0x02`) leídos directamente del firmware del SSD, sin estimaciones ni controladores de kernel.
- **Información emergente SMART NVMe y reportes:** Al pasar el cursor por una fila NVMe se muestran **Leído · Escrito · Encendidos · Apagados inseguros**, y los informes Markdown, HTML y PDF incluyen la nueva columna.
- **¿Por qué los HDD mecánicos muestran `—`?** Los discos giratorios no tienen memoria NAND (ni desgaste `%` ni contador TBW) y la mayoría de los HDD SATA de escritorio no exponen contadores de escritura total; WhyCrash muestra `—` en lugar de inventar valores.

### 🎉 Novedades en v1.5.0

- **Analizador NTFS `$MFT` de solo lectura (`core/ntfs_mft.py`) + respaldo paralelo:** Con permisos de administrador en volúmenes NTFS, lee `$MFT` directamente (`GENERIC_READ`) para indexar más de un millón de archivos en segundos, con respaldo automático a `os.scandir` paralelo.
- **4 subpestañas de almacenamiento:** Tarjetas de unidades en vivo e indicador de motor (`NTFS MFT` / `Escaneo Rápido`) sobre **Resumen y Gráfico**, **Árbol y Mapa** (`QTreeView` perezoso con barras `%`, migas de pan y mapa interactivo `QPainter`), **Archivos Grandes y Tipos** (Top 100 buscable + desglose por extensiones) y **Aplicaciones**.
- **Explorer fiable y filtro de metadatos `$`:** *Mostrar en el Explorador* usa ahora `SHOpenFolderAndSelectItems` (compatible con rutas con espacios y Unicode); las entradas NTFS `$` se ocultan con el filtro de Windows/sistema.
- **Telemetría real NVMe SMART Log Page `0x02` (sin drivers):** Consulta directa `IOCTL_STORAGE_QUERY_PROPERTY` para mostrar horas de encendido (`PowerOnHours`), desgaste real (`PercentageUsed`) y estado crítico en SSD NVMe.
- **Pulido de Modo Oscuro y progreso:** Estilos completos para `QTreeView` y `QHeaderView` en tablas vacías, barras `%` alineadas y corrección de desbordamiento de 32 bits en el progreso de escaneo.

### 🎉 Novedades en v1.4.0

- **Almacenamiento y Aplicaciones (Nueva 7.ª pestaña):** Tarjetas de unidades en vivo con detección USB (`WM_DEVICECHANGE`), analizador de espacio cancelable (gráfico circular `QPainter`, 9 categorías, 25 carpetas más grandes y filtro instantáneo de Windows/sistema) y lista de aplicaciones instaladas desde el registro.
- **Monitor del Sistema en Vivo (sin drivers):** Gráficos de 60 muestras de CPU/RAM/GPU NVIDIA usando APIs nativas de Win32 (`GetSystemTimes`, `GlobalMemoryStatusEx`) y `nvml.dll` opcional, evitando controladores de kernel por compatibilidad con anti-cheats y antivirus.
- **RAM XMP/EXPO, Seguridad/Estabilidad y Detector de Conflictos:** Detalle de DDR/velocidad/voltaje/XMP; indicadores de TPM 2.0, Arranque Seguro, VBS, Inicio Rápido, HAGS, archivo de paginación y volcado; y detección de superposiciones, anti-cheat/tuning y antivirus duplicados.
- **Aviso de Modo Demo:** Al activar manualmente el Modo Demo se muestra un aviso claro de datos simulados con la opción "No volver a mostrar este aviso".

### 🎉 Novedades en v1.3.0

Tras `v1.2.0`, quise llevar WhyCrash más allá de leer registros: detectar reinicios silenciosos del kernel, vigilar la salud real del hardware/discos y conectar cada diagnóstico con herramientas seguras de reparación de Windows:

- **Soporte para `LiveKernelReports` (`[LKR]`):** Cuando Windows se recupera en silencio de un bloqueo de GPU (`0x141`, `0x117`, `0x193`, `0x1A8`) o un fallo USB3/WHEA sin pantalla azul completa, guarda volcados en `C:\Windows\LiveKernelReports\`. Ahora los analizo con un nuevo filtro de **Tipo de volcado** (`Todos / BSOD / Live Kernel / Fallos de apps`), penalización más ligera en la puntuación de salud v2 y correlación automática con incidentes.
- **Perfil de hardware, antigüedad de BIOS y salud SMART de discos (Nueva 6.ª pestaña — Hardware y Herramientas):** Sin dependencias nuevas, leo vía PowerShell/CIM la CPU, RAM, placa base, versión y antigüedad de BIOS (aviso si supera 3 años) y métricas SMART (temperatura, desgaste `%`, errores de lectura/escritura y horas encendido). Los discos en estado de aviso o crítico penalizan la estabilidad del sistema y los números de serie se ocultan al anonimizar.
- **Caja de diagnóstico y reparación segura + accesos directos inteligentes:** Integré 9 utilidades oficiales de Windows (`DISM /CheckHealth`, `sfc /verifyonly`, `chkdsk C: /scan`, `powercfg /sleepstudy`, `powercfg /batteryreport`, `sfc /scannow`, `DISM /RestoreHealth`, `ipconfig /flushdns` y `mdsched.exe`) con consola en vivo compatible con UTF-16-LE, comprobación de administrador y confirmación explícita para reparaciones (sin `shell=True`). Desde eventos, BSOD o incidentes puedes saltar directo a la herramienta recomendada.
- **IA de causa raíz en incidentes y Asesor IA del sistema:** El modal de incidentes ahora analiza toda la línea de tiempo, controladores, actualizaciones y hardware para proponer una causa raíz unificada. En Resumen, el **Asesor IA del sistema** sintetiza todo el análisis en un diagnóstico breve y los 3 siguientes pasos seguros prioritarios.
- **Historial y comparación de análisis (`¿Qué cambió?` / Baseline Diff):** Guardo instantáneas locales ligeras y sin datos personales. Pulsa **Comparar** en la barra superior para ver diferencias de salud, controladores cambiados, nuevas actualizaciones, incidentes nuevos/resueltos, volcados nuevos y desgaste SMART.
- **Monitor en bandeja del sistema (`--tray`) y notificaciones:** Permite minimizar a la bandeja al cerrar, iniciar con Windows en modo bandeja y recibir avisos nativos ante nuevos eventos críticos, BSOD o volcados `LiveKernelReports`.
- **`.evtx` externos, reglas de silencio, resumen WER y paquete de soporte (`.zip`):**
  - Importa registros `.evtx` exportados de otro equipo mediante selector o arrastrar y soltar (`[EXT]`, excluidos de la correlación local de actualizaciones).
  - Silencia permanentemente pares inofensivos `Proveedor + ID de evento` y recalcula la puntuación al instante.
  - Añadí un resumen deduplicado de **Fallos recientes de apps (WER)** desde `Win32_ReliabilityRecords` (penalización ligera con tope solo en *Apps y servicios*).
  - Exporta un único **Paquete de soporte (`.zip`)** anonimizado con `report.html`, `report.md`, `report.pdf` y `summary.json`.
- **Correcciones clave y arquitectura:**
  - Añadí un traductor sin conexión (`TR ↔ EN ↔ ES`) para títulos de actualizaciones de Windows; al cambiar el idioma de la interfaz, los títulos se traducen al instante.
  - Corregí el aviso de actualización de seguridad del Modo Demo que permanecía visible al volver al modo real.
  - Modularicé `main_window.py` en pestañas separadas (`overview_tab.py`, `events_tab.py`, `bsod_tab.py`, `hardware_tools_tab.py`) y añadí una suite de 22 pruebas `unittest` en `tests/`.

### 🎉 Novedades en v1.2.0

Tras `v1.1.0`, recopilé comentarios reales de amigos y realicé pruebas en vivo en mi propio equipo para añadir las mejoras que más diferencia marcan en el uso diario:

- **Motor de correlación de incidentes:** Agrupa eventos dispersos y volcados BSOD reales recientes (`<=30d`) que comparten familia de hardware/controlador o ventana de `±15 min` en una sola tarjeta de causa raíz con **hardware afectado**, **causa probable**, **confianza**, **estado**, soluciones y una **línea de tiempo** interactiva que te lleva directo al evento o BSOD correspondiente.
- **Puntuación de salud v2 (4 subcategorías + decaimiento temporal + separación Kernel/App):** Corregí el problema por el que volcados antiguos o decenas de avisos medios dejaban la puntuación clavada en `10/100`:
  - Ahora muestra subpuntuaciones de **Estabilidad del sistema**, **Controladores y hardware**, **Salud de red** y **Apps y servicios**.
  - Los BSOD de más de 90 días ya no penalizan.
  - **Corrección clave:** Los volcados de usuario (`MDMP (User-Mode)` en `AppData\Local\CrashDumps`) ya no cuentan como BSOD de kernel ni fallos de controlador `.sys`; solo aplican una penalización ligera en *Apps y servicios* y no contaminan el grupo de fallos de kernel.
- **Pestaña dedicada de Actualizaciones + impacto 72h:** Combina `Microsoft.Update.Session` con `Get-HotFix`. Filtra por **Seguridad / Controlador / Normal / Opcional**, compara errores **72h antes y después** (errores resueltos y nuevos), comprueba actualizaciones pendientes en segundo plano y muestra un aviso en Resumen si hay actualizaciones de seguridad pendientes.
- **Pestaña unificada de Controladores y GPU (NVIDIA / Intel / AMD):** Tarjetas destacadas de GPU con versión legible (p. ej. GeForce `582.78`), antigüedad, recuento de fallos/TDR y enlaces oficiales de descarga, más un inventario completo de controladores PnP filtrable por estado y clase.
- **Filtros de fecha y búsqueda (Eventos y BSOD):** Añadidos accesos rápidos (`Todas / 24h / 7d / 30d / 90d / Rango personalizado`) en ambas pestañas y búsqueda en BSOD y Minidumps.
- **Aviso al iniciar ante nuevos BSOD:** Si aparece un nuevo volcado **BSOD de kernel** desde tu última sesión, WhyCrash te propone inspeccionarlo en un clic (sin molestar en la primera ejecución).
- **Mejoras de interfaz e informes:** La vista de Resumen ahora admite desplazamiento vertical para no comprimirse en ventanas pequeñas, amplié la barra lateral y añadí el desglose de salud, incidentes y resumen de GPU a los informes HTML/Markdown/PDF.

### 🎉 Novedades y correcciones en v1.1.0 (Gran Actualización)

Después de `v1.0.0`, probé WhyCrash con registros y volcados reales de Windows, corregí cada fallo detectado y añadí las funciones principales:

- **Soporte completo en Español (`ES`):** Toda la interfaz, informes, las 65 reglas de la base de conocimientos, prompts de IA y el traductor sin conexión de eventos funcionan ahora en **EN / TR / ES** desde el menú de idioma de la barra lateral.
- **Sincronización estricta del idioma de IA + corrección UTF-8:** La IA responde estrictamente en el idioma activo de la app (`EN`, `TR` o `ES`), incluso si el registro del sistema está en otro idioma. Se corrigió el problema de codificación `ISO-8859-1` en streaming SSE y las respuestas se guardan por idioma.
- **Exportación de informes en PDF:** Genera informes `.pdf` limpios, vectoriales y anonimizados usando el motor integrado de PyQt6 (`QPrinter` + `QTextDocument`), sin dependencias adicionales.
- **IA opcional en la nube (OpenRouter y Gemini API — BYOK):** Además de Ollama / LM Studio locales, puedes conectar **OpenRouter** o **Gemini API** con tu propia clave.
  - Las claves se guardan localmente por proveedor en `QSettings` y pueden verse, editarse o borrarse (**`✓ Guardada`** / **Mostrar** / **Borrar**).
  - OpenRouter verifica realmente la clave mediante `/auth/key` y recomienda modelos técnicos gratuitos verificados (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free`, `prime-intellect/intellect-4:free`, etc.).
  - Al cambiar a un proveedor en la nube, la anonimización se activa automáticamente y se muestra un aviso de privacidad claro.
- **Analizador de fotos BSOD (Windows OCR local + IA con visión opcional):** Arrastra una foto de pantalla azul tomada con el móvil. `Windows.Media.Ocr` extrae el código y controlador sin conexión y los cruza con la base de conocimientos (texto editable + *Reemparejar KB*), o puedes enviar la imagen a un modelo con visión.
- **Volcados `.dmp` externos, arrastrar y soltar e instalación automática de WinDbg:** Arrastra un `.dmp` de otro equipo directamente a la ventana. Se etiqueta como `[EXTERNO]`, no se mezcla con tus actualizaciones locales y no afecta tu puntuación de salud. Si falta WinDbg (`cdb.exe`), WhyCrash puede instalar `Microsoft.WinDbg` automáticamente mediante `winget` y ejecutar `!analyze -v`.
- **Base de conocimientos auditada de 65 reglas (34 → 65):** Incluye los **26 códigos BSOD** de núcleo, **6 excepciones MDMP** de usuario (`0x80000003`, `0xC0000409`, `0xC0000005`, `0xC00000FD`, `0xC0000374`, `0xE0434352`) y reglas reales de eventos. Se corrigió la distinción `volmgr 161/162` (`161` = fallo, `162` = éxito), se eliminaron palabras clave ambiguas (`141`, `117`) y se añadieron pasos de solución de respaldo para eventos sin regla específica.
- **Traducción sin conexión de eventos sin procesar (`TR ↔ EN ↔ ES`):** Los mensajes habituales de Windows se traducen automáticamente sin conexión al idioma activo, con un botón **Original** para alternar al texto nativo.

### Configuración opcional de IA local y en la nube

#### 1. IA local — Instalación de Ollama y modelos recomendados (Por defecto · 100% sin conexión)

Abre PowerShell o Windows Terminal y ejecuta:

```powershell
winget install Ollama.Ollama
```

También puedes descargarlo directamente desde [ollama.com/download](https://ollama.com/download). Para verificar la instalación:

```powershell
ollama --version
```

> Si PowerShell no reconoce `ollama` justo después de instalarlo, cierra y vuelve a abrir la ventana para refrescar el `PATH`.

Modelos recomendados según tu hardware:

| Modelo | Tamaño aprox. | Comando | Recomendado para |
| :--- | :---: | :--- | :--- |
| **`qwen2.5:3b`** | ~2.0 GB | `ollama pull qwen2.5:3b` | **La mejor opción ligera.** Rápido y equilibrado en EN/TR/ES. |
| **`gemma3:4b`** | ~3.3 GB | `ollama pull gemma3:4b` | Explicaciones muy claras con 4–6 GB VRAM / 8–16 GB RAM. |
| **`qwen2.5vl:3b`** | ~3.2 GB | `ollama pull qwen2.5vl:3b` | Modelo local de **visión para analizar fotos BSOD**. |
| **`qwen2.5:7b`** | ~4.7 GB | `ollama pull qwen2.5:7b` | Análisis más profundo con 8 GB+ VRAM o 16 GB+ RAM. |

Después de descargar un modelo, abre **Ajustes de IA** → **Ollama** en la barra lateral y pulsa **Verificar y cargar modelos**.

> **¿Usas LM Studio?** Inicia el servidor en la pestaña **Local Server** (`http://localhost:1234/v1` por defecto) y selecciona **LM Studio** en WhyCrash.

#### 2. IA opcional en la nube (BYOK) — Cómo obtener tus claves API

Si no tienes una GPU potente o prefieres modelos en la nube, puedes conectar tu propia clave API. Las claves se guardan únicamente en tu PC dentro de `QSettings` (editables y borrables en cualquier momento) y la anonimización queda activada por defecto.

##### Google Gemini API (Google AI Studio)
1. Ve a [aistudio.google.com/apikey](https://aistudio.google.com/apikey) e inicia sesión con tu cuenta de Google.
2. Pulsa **Create API key**, crea una clave nueva y cópiala.
3. En WhyCrash, abre **Ajustes de IA** → **Gemini API (Nube · BYOK)**.
4. Pega la clave en **Clave API** y pulsa **Verificar y cargar modelos**.
5. Elige un modelo recomendado (`gemini-3.6-flash`, `gemini-3.5-flash-lite` o `gemini-2.5-flash`) y pulsa **Guardar**. *(Admite texto y análisis visual de fotos BSOD.)*

##### OpenRouter
1. Ve a [openrouter.ai/keys](https://openrouter.ai/keys) e inicia sesión.
2. Pulsa **Create Key**, genera tu clave API y cópiala.
3. En WhyCrash, abre **Ajustes de IA** → **OpenRouter (Nube · BYOK)**.
4. Pega la clave en **Clave API** y pulsa **Verificar y cargar modelos** (se verifica en tiempo real con `/auth/key`).
5. Elige un modelo técnico gratuito verificado (`openrouter/free`, `google/gemma-4-31b-it:free`, `nvidia/nemotron-3-ultra-550b-a55b:free`, `nvidia/nemotron-3.5-super-vl:free`, `z-ai/glm-5.3:free`, etc.) y pulsa **Guardar**.

### Descargas e Integridad

- **GitHub Releases:** [Página de Releases](https://github.com/f0rlinux-git/WhyCrash/releases)
- **SHA-256 (`WhyCrash.exe` v2.0.0):**
```text
5b1af931bf4db3e3232427ef00648f0f29861ee36a97832037dc0401a83e67b4
```
> Los ejecutables PyInstaller sin firmar pueden generar falsos positivos ocasionales en Windows Defender. Verifica el archivo con `Get-FileHash .\WhyCrash.exe -Algorithm SHA256` o ejecútalo desde el código fuente (`pip install -r requirements.txt && python main.py`).

---

### Proje Yapısı · Project Structure · Estructura

```text
WhyCrash/
├── main.py                     # Entry point, High-DPI, crash logger
├── core/
│   ├── utils.py                # PyInstaller paths, UAC, startup registry, anonymizer
│   ├── i18n.py                 # Live EN / TR / ES translator
│   ├── event_reader.py         # Get-WinEvent / .evtx / Get-HotFix + XML EventData & Live Watch
│   ├── precision_diagnostics.py# Deep XML Kernel-Power 41 & WHEA-Logger diagnostics
│   ├── event_translator.py     # Offline TR <-> EN <-> ES raw event translator
│   ├── dump_scanner.py         # MDMP/PAGEDU64 & LiveKernelReports parser + WinDbg installer
│   ├── bsod_photo.py           # Native Windows.Media.Ocr BSOD photo parser
│   ├── hardware_scanner.py     # CPU/RAM XMP/EXPO, TPM/Security flags & NVMe SMART (Log 0x02 / TBW)
│   ├── boot_battery_scanner.py # Boot perf (Events 100/101), battery health & wake sources
│   ├── live_telemetry.py       # Driverless live CPU/RAM/GPU (nvml.dll + Windows pdh.dll)
│   ├── network_power_scanner.py# Network/Lag Culprit Radar (IcmpSendEcho dual-ping, EEE, S0/S3, ASPM)
│   ├── stutter_monitor.py      # Driverless LatencyMon-Lite (PDH DPC/ISR/Timer), Black Box & Module Detective
│   ├── timeline_engine.py      # Unified Crash Timeline merger & 48h causality hint detector
│   ├── health_certificate.py   # Anonymized single-page PC Health Certificate (PNG / PDF)
│   ├── startup_scanner.py      # Startup items & tightened overlay/anti-cheat/AV conflict detector
│   ├── kernel_scanner.py       # 4-layer Ring 0 Mini Security Audit (advapi32, psapi, WinVerifyTrust, SHA-256, BYOVD)
│   ├── uninstaller.py          # Deep uninstaller, 6-layer leftover & ghost scanner, .reg backup & safety guards
│   ├── app_center.py           # App Center: winget catalog, installed detection, bulk queue, upgrades & JSON profiles
│   ├── app_updater.py          # Privacy-first manual GitHub Releases update checker
│   ├── ntfs_mft.py             # Pure-Python read-only NTFS $MFT scanner
│   ├── storage_scanner.py      # Live drives, hybrid disk analyzer & installed apps reader
│   ├── wer_scanner.py          # Win32_ReliabilityRecords app crash summary collector
│   ├── ignore_rules.py         # QSettings custom muted (provider, event_id) rules
│   ├── log_cleaner.py          # Recycle Bin dump cleanup & System/Application event log reset
│   ├── snapshot_manager.py     # Privacy-safe baseline snapshots & diff engine
│   ├── repair_runner.py        # Safe diagnostic/repair toolbox + smart deep-link recommender
│   ├── analyzer.py             # KB matcher, Health Score v2, LKR/SMART/WER weighting
│   ├── incident_engine.py      # Root-cause clustering & trilingual incident timelines
│   ├── update_analyzer.py      # WUA + HotFix merger, 72h impact & TR/EN/ES title translator
│   ├── driver_scanner.py       # GPU/PnP, missing/HWID decoder, catalog URLs & virtual filter
│   ├── driver_updater.py       # WUA WHQL updater, BIOS check-only, backup & .cab/.zip SUBSYS guard
│   ├── local_ai.py             # Ollama, LM Studio, OpenRouter, Gemini & System Advisor AI
│   ├── reporter.py             # Anonymized HTML, Markdown, PDF & .zip support bundle exporter
│   └── demo_data.py            # Synthetic demo dataset (BSOD, LKR, SMART/TBW, WER, baseline)
├── ui/
│   ├── main_window.py          # 9-view shell with Tray Sentinel (--tray), USB WM_DEVICECHANGE & DnD
│   ├── overview_tab.py         # KPIs, Health v2, Incidents, AI Advisor, Chart & WER summary
│   ├── events_tab.py           # Events filter/inspector, XML evidence box, Mute & repair links
│   ├── bsod_tab.py             # BSOD, LiveKernelReports, App Dumps, WinDbg & smart repair links
│   ├── updates_tab.py          # Windows Updates tab with category filters & 72h impact
│   ├── drivers_tab.py          # Featured GPU cards & searchable PnP driver inventory
│   ├── hardware_tools_tab.py   # Live Monitor (NVML/PDH), Boot/Battery, SMART/TBW & repair toolbox
│   ├── storage_tab.py          # Storage & Apps: drives, folder tree, treemap, large files & apps
│   ├── kernel_tab.py           # Ring 0 inspector: 5 KPIs, 7 cols, sig/BYOVD alerts & VirusTotal hash lookup
│   ├── app_center_tab.py       # Unified App Center: Bulk Install, Bulk Update & embedded Deep Uninstaller
│   ├── app_queue_dialog.py     # Live sequential winget install/upgrade queue dialog with cancel & log viewer
│   ├── uninstaller_tab.py      # Deep app uninstaller, ghost/orphan scanner & custom uninstalled search
│   ├── leftover_review_dialog.py # Grouped leftover preview modal (Recycle Bin + .reg backup)
│   ├── incident_dialog.py      # Correlated incident timeline, repair links & AI root-cause
│   ├── diff_dialog.py          # Baseline Snapshot & Diff comparison modal
│   ├── ignore_rules_dialog.py  # Custom muted rules manager modal
│   ├── clear_logs_dialog.py    # Safe System/Application event log reset modal with .evtx backup
│   ├── ai_dialog.py            # Local & BYOK Cloud AI settings dialog
│   ├── bsod_photo_dialog.py    # BSOD Photo Analyzer modal
│   ├── driver_update_dialog.py # WUA driver updater, backup/restore & .cab/.zip installer modals
│   ├── app_update_dialog.py    # Privacy-first manual GitHub Releases update checker modal
│   ├── guide_dialog.py         # Searchable trilingual (EN/TR/ES) 20-topic in-app glossary
│   ├── timeline_widget.py      # Dual-lane custom-painted Unified Crash Timeline widget
│   ├── chart_widget.py         # QPainter daily trend chart
│   ├── icons.py                # Custom QPainter vector icon set
│   └── styles.py               # Dark & Light QSS themes + reusable FlowLayout
├── tests/                      # 210-test unittest suite (21 files: v2.0 diagnostics/timeline/cert, App Center, Ring 0, i18n)
├── data/
│   ├── error_kb.json           # 95 audited trilingual (EN/TR/ES) diagnostic rules
│   └── app_catalog.json        # 138 verified official winget apps (10 categories, 6 presets, EN/TR/ES)
├── locales/{en,tr,es}.json     # UI catalogs (1293 keys x 3 languages)
├── assets/
│   ├── logo.png                # Black-Box Sentinel brand mark (UI & HTML/PDF reports)
│   └── icon.ico                # Multi-resolution Windows app icon
├── docs/
│   ├── social-preview.png      # Evergreen GitHub social preview banner (1280x640)
│   └── screenshots/            # Screenshots gallery
├── requirements.txt            # Python dependencies
├── build_exe.py                # Icon generator & PyInstaller --onefile builder
└── LICENSE                     # MIT License
```

### Geliştirici & Lisans · Developer & License

- **Geliştirici / Developer / Desarrollador:** [f0rlinux](https://github.com/f0rlinux-git)
- **Lisans / License / Licencia:** [MIT License](./LICENSE)
