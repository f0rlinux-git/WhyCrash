<div align="center">

# WhyCrash

**Windows 10 / 11 için yerel çalışan Olay Günlüğü ve Mavi Ekran (BSOD) analiz aracı**  
*Local-first Windows 10 / 11 Event Log & BSOD Minidump analyzer*

[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D6?style=flat-square&logo=windows&logoColor=white)](https://github.com/f0rlinux-git/WhyCrash)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![GUI](https://img.shields.io/badge/PyQt6-Desktop%20UI-41CD52?style=flat-square)](https://riverbankcomputing.com/software/pyqt/)
[![Privacy](https://img.shields.io/badge/Veri%20%7C%20Privacy-100%25%20Yerel-22c55e?style=flat-square)](https://github.com/f0rlinux-git/WhyCrash)
[![License: MIT](https://img.shields.io/badge/Lisans-MIT-6366f1?style=flat-square)](./LICENSE)
[![Developer](https://img.shields.io/badge/Geli%C5%9Ftirici-f0rlinux-181717?style=flat-square&logo=github)](https://github.com/f0rlinux-git)

**[Türkçe](#turkce)** · **[English](#english)** · **[Ekran Görüntüleri / Screenshots](#screenshots)** · **[İndir / Releases](https://github.com/f0rlinux-git/WhyCrash/releases)**

</div>

<a id="screenshots"></a>
<h2 align="center">Ekran Görüntüleri · Screenshots</h2>

<table>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış (Koyu Tema) · Overview (Dark Theme)</strong><br><br>
      <img src="docs/screenshots/overview-dark.png" alt="WhyCrash Genel Bakış - Koyu Tema" width="100%"><br>
      <sub><b>TR:</b> Sistem sağlık puanı, kritik olay/BSOD sayaçları, günlük trend grafiği, öne çıkan sorunlar ve son Windows güncellemeleri.<br><b>EN:</b> System health score, critical &amp; BSOD counters, daily trend chart, top issues, and recent Windows updates.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış (Açık Tema) · Overview (Light Theme)</strong><br><br>
      <img src="docs/screenshots/overview-light.png" alt="WhyCrash Genel Bakış - Açık Tema" width="100%"><br>
      <sub><b>TR:</b> Sol alt menüden tek tıkla geçilebilen yüksek kontrastlı açık tema, Canlı İzleme ve anlık TR/EN dil geçişi.<br><b>EN:</b> High-contrast light theme toggled from the sidebar, alongside Live Watch and instant EN/TR switching.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Olaylar ve Tanı Paneli · Events &amp; Diagnostic Inspector</strong><br><br>
      <img src="docs/screenshots/events-dark.png" alt="WhyCrash Olaylar ve Tanı Paneli" width="100%"><br>
      <sub><b>TR:</b> Gruplanmış Sistem/Uygulama olayları, gürültü gizleme filtresi, yerleşik bilgi bankası çözümleri, ham log ve yerel YZ yorumu.<br><b>EN:</b> Grouped System &amp; Application events, noise filter, built-in KB steps, raw details, and offline Local AI output.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>BSOD ve Minidump Analizi · BSOD &amp; Minidump Parser</strong><br><br>
      <img src="docs/screenshots/bsod-minidumps.png" alt="WhyCrash BSOD ve Minidump Analizi" width="100%"><br>
      <sub><b>TR:</b> <code>MDMP</code> ve çekirdek minidump dosyalarından okunan durdurma kodu, şüpheli sürücü/modül, OS yapısı, yüklü modüller ve YZ analizi.<br><b>EN:</b> Stop code, suspected driver/module, OS build, loaded modules, and Local AI triage parsed directly from <code>.dmp</code> files.</sub>
    </td>
  </tr>
</table>

<p align="center">
  <strong>Yerel YZ Ayarları · Local AI Settings</strong><br><br>
  <img src="docs/screenshots/local-ai-settings.png" alt="WhyCrash Yerel YZ Ayarları" width="520"><br>
  <sub><b>TR:</b> Ollama veya LM Studio bağlantısı, tek tıkla model yükleme, önerilen hafif model çipleri ve veri anonimleştirme ayarı.<br><b>EN:</b> Ollama or LM Studio setup, one-click model discovery, recommended lightweight model chips, and prompt anonymization.</sub>
</p>

---

<a id="turkce"></a>
## 🇹🇷 Türkçe

Bilgisayar kendi kendine kapanınca ya da mavi ekran verince Olay Görüntüleyici'ye girip `Kernel-Power 41`, `0x00000116`, `BugCheck 1001` gibi onlarca karmaşık kayıt arasında kaybolmak yerine bunları tek ekranda, anlaşılır bir dille görmek için yazdım.

Her şey doğrudan kendi bilgisayarında çalışır. Dışarıya, buluta veya herhangi bir telemetri sunucusuna veri gönderilmez.

### Yapay zeka olmadan da çalışır

WhyCrash'i kullanmak için herhangi bir yapay zeka kurmak zorunda değilsin. Program kutudan çıktığı haliyle tek başına işini görür:

- **Yerleşik Bilgi Bankası:** 34 adet sık karşılaşılan Windows hatası ve mavi ekran kodu (`Kernel-Power 41`, `Display 4101`, `nvlddmkm`, `WHEA-Logger`, `disk/NTFS`, `volmgr`, `MEMORY_MANAGEMENT`, `VIDEO_TDR_FAILURE`, `DRIVER_IRQL_NOT_LESS_OR_EQUAL` vb.) Türkçe ve İngilizce açıklamaları, olası nedenleri ve çözüm adımlarıyla birlikte gömülü gelir.
- **Gereksiz Windows gürültüsünü ayıklar:** Her sağlıklı Windows PC'de çıkan `DCOM 10016`, `DeviceSetupManager 131`, `Kernel-EventTracing` gibi zararsız uyarıları tek tıkla gizleyebilirsin.
- **BSOD ve Minidump okuyucu:** `C:\Windows\Minidump` ve `%LOCALAPPDATA%\CrashDumps` klasörlerindeki `.dmp` dosyalarını harici araç gerektirmeden doğrudan Python ile okur (hem `MDMP` hem çekirdek `PAGEDU64` / `PAGEDUMP` formatlarını destekler).
- **Windows Update ilişkisi:** Bir hata, son 72 saat içinde kurulan bir Windows güncellemesinden (`Get-HotFix`) sonra ortaya çıktıysa bunu ayrıca işaretler.
- **Canlı İzleme & Demo Modu:** Arka planda 5 saniyede bir yeni hata düşüp düşmediğini kontrol eder. İstersen kendi loglarını taratmadan örnek veriyle arayüzü denemek için Demo Modu da var.
- **Koyu / Açık tema & anlık TR/EN geçiş:** Sol alttan tek tıkla dil ve tema değişir.
- **Anonim rapor çıkarma:** Forumlarda veya teknik destekte paylaşmadan önce kullanıcı adı, bilgisayar adı, `C:\Users\...` yolları, SID, e-posta, MAC ve IP adreslerini gizleyerek HTML ya da Markdown rapor alabilirsin.
- **Yönetici izni:** Program normal kullanıcı olarak da açılır. `C:\Windows\Minidump` kilitliyse üstte çıkan uyarıdan tek tıkla *Yönetici Olarak Başlat* diyebilirsin.

---

### İsteğe bağlı Yerel LLM (Ollama / LM Studio) desteği

Yerleşik bilgi bankası yetmediğinde veya spesifik bir ham log kaydını daha detaylı yorumlatmak istediğinde kendi bilgisayarında çalışan bir yerel yapay zeka modelini bağlayabilirsin. İstekler yalnızca `localhost` üzerinden gider.

#### 1. Windows 10/11'de Ollama kurulumu

En kolay yolu Windows Terminal veya PowerShell açıp şu komutu yazmak:

```powershell
winget install Ollama.Ollama
```

İstersen doğrudan [ollama.com/download](https://ollama.com/download) adresinden kurulum dosyasını indirip normal program gibi de kurabilirsin.

Kurulum bitince çalıştığını kontrol etmek için:

```powershell
ollama --version
```

> Kurulumdan hemen sonra `ollama` komutu tanınmazsa PowerShell penceresini kapatıp yeniden açman yeterli (`PATH` yenilenir).

#### 2. Önerdiğim hafif ve analizde başarılı modeller

Log ve mavi ekran analizi için dev modellere gerek yok. Donanımına göre şu modeller gayet hızlı ve düzgün sonuç veriyor:

| Model | Yaklaşık Boyut | İndirme Komutu | Ne zaman tercih etmeli? |
| :--- | :---: | :--- | :--- |
| **`qwen2.5:3b`** | ~2.0 GB | `ollama pull qwen2.5:3b` | **Düşük RAM/VRAM için ilk önerim.** Hızlı açılır, Türkçe ve İngilizce teknik özetlerde gayet dengeli. |
| **`gemma3:4b`** | ~3.3 GB | `ollama pull gemma3:4b` | 4–6 GB VRAM / 8–16 GB RAM varsa çok temiz ve akıcı Türkçe açıklamalar verir. |
| **`phi4-mini`** | ~2.5 GB | `ollama pull phi4-mini` | Microsoft'un hafif modeli; Windows hata kodları ve adım adım çözüm listelerinde net cevap verir. |
| **`qwen2.5:7b`** | ~4.7 GB | `ollama pull qwen2.5:7b` | 8 GB+ VRAM (veya 16 GB+ RAM) varsa daha derin kök neden yorumları için ideal. |
| **`llama3.2:3b`** | ~2.0 GB | `ollama pull llama3.2:3b` | Çoğunlukla İngilizce kullanıyorsan hafif ve hızlı bir alternatif. |

Örneğin `qwen2.5:3b` indirmek için PowerShell'e şunu yazman yeterli:

```powershell
ollama pull qwen2.5:3b
```

#### 3. WhyCrash'e bağlama

1. Sol menüdeki **Yerel YZ** butonuna tıkla (Ollama veya LM Studio seçebilirsin).
2. **Bağlan ve Modelleri Yükle** butonuna bas. İstersen alttaki önerilen model çiplerinden birine tıklayarak model adını hızlıca doldurabilirsin.
3. **Kişisel verileri anonimleştir** seçeneğini açık bırakmanı öneririm.
4. **Kaydet** dedikten sonra Olaylar ve BSOD ekranındaki **Yerel YZ'ye Sor** butonları aktif olur.

> LM Studio kullanıyorsan uygulamanın **Local Server** sekmesinden sunucuyu başlatıp (varsayılan `http://localhost:1234/v1`) WhyCrash'te sağlayıcı olarak **LM Studio** seçmen yeterli.

---

### İndirme ve Sürümler

Hazır Windows 10/11 paketlerini iki farklı yerden alabilirsin:

- **GitHub Releases:** [Releases sayfası](https://github.com/f0rlinux-git/WhyCrash/releases)
- **Repo içindeki sürüm klasörü:** [`releases/v1.0.0/`](./releases/v1.0.0/)
  - `WhyCrash-v1.0.0-win64.zip` (`WhyCrash.exe`, `LICENSE`, `README.md`)
  - `WhyCrash-v1.0.0-win64.rar` (`WhyCrash.exe`, `LICENSE`, `README.md`)
  - `SHA256SUMS.txt`

Yeni sürüm çıkardığımda `releases/` altında yeni versiyon klasörüyle birlikte paylaşacağım.

---

### Güvenlik ve Windows Defender Notu

> **Not:** İmzalanmamış PyInstaller `.exe` dosyaları Windows Defender'da zaman zaman yanlış pozitif (false-positive) uyarı verebilir. İndirdiğin dosyanın bütünlüğünü aşağıdaki SHA-256 değeriyle doğrulayabilir ya da istersen doğrudan kaynak koddan kendin derleyebilirsin.

**WhyCrash v1.0.0 (`WhyCrash.exe`) SHA-256:**
```text
e20124a3f50abfa8a3c705a78263a32174fc390dace8752cede50c2037533cc6
```

İndirdiğin dosyanın bütünlüğünü PowerShell'de şu komutla doğrulayabilirsin:

```powershell
Get-FileHash .\WhyCrash.exe -Algorithm SHA256
```

İstersen hazır `.exe` yerine doğrudan kaynak koddan da çalıştırabilir veya kendi `.exe` dosyanı kendin derleyebilirsin:

```powershell
git clone https://github.com/f0rlinux-git/WhyCrash.git
cd WhyCrash
pip install -r requirements.txt

# Doğrudan Python ile çalıştırmak için:
python main.py

# Demo verisiyle denemek için:
python main.py --demo

# Kendi taşınabilir dist/WhyCrash.exe dosyanı derlemek için:
python build_exe.py
```

---

### Proje Yapısı

```text
WhyCrash/
├── main.py                     # Giriş noktası, High-DPI ve hata yakalayıcı
├── core/
│   ├── utils.py                # PyInstaller uyumlu path, UAC, anonimleştirme
│   ├── i18n.py                 # Canlı TR/EN çeviri yöneticisi
│   ├── event_reader.py         # Gizli PowerShell Get-WinEvent / Get-HotFix + canlı izleme
│   ├── dump_scanner.py         # Saf Python MDMP ve çekirdek PAGEDU64/PAGEDUMP okuyucu
│   ├── analyzer.py             # Bilgi bankası eşleştirme, gürültü filtresi, KB ilişkisi
│   ├── local_ai.py             # Ollama ve LM Studio yerel istemcisi
│   ├── reporter.py             # Anonim HTML & Markdown rapor üreticisi
│   └── demo_data.py            # Demo modu için örnek veri seti
├── ui/
│   ├── main_window.py          # Sol menülü ana pencere (Genel Bakış, Olaylar, BSOD)
│   ├── icons.py                # Özel QPainter vektör ikon seti
│   ├── chart_widget.py         # QPainter ile günlük trend grafiği
│   ├── ai_dialog.py            # Yerel YZ ayarları ve hızlı model seçici
│   └── styles.py               # Koyu ve Açık QSS temaları
├── data/error_kb.json          # 34 adet Türkçe/İngilizce Windows hata kuralı
├── locales/{tr,en}.json        # Arayüz çeviri dosyaları
├── docs/screenshots/           # Ekran görüntüleri
├── releases/v1.0.0/            # Sürümlü .zip / .rar paketleri ve SHA256SUMS.txt
├── build_exe.py                # İkon üretici ve tek dosya PyInstaller derleyici
└── LICENSE                     # MIT Lisansı
```

### Geliştirici & Lisans

- **Geliştirici:** [f0rlinux](https://github.com/f0rlinux-git)
- **Lisans:** [MIT License](./LICENSE)

---

<a id="english"></a>
## 🇬🇧 English

I built **WhyCrash** so you don't have to dig through dozens of cryptic `Kernel-Power 41`, `0x00000116`, or `BugCheck 1001` entries in Windows Event Viewer whenever your PC randomly restarts or blue-screens. It puts everything on one clean screen in plain language (English and Turkish).

Everything runs locally on your machine — no cloud services, no accounts, and no telemetry.

### Works completely without AI

You don't need to install any LLM to use WhyCrash. It works out of the box on Windows 10 and 11:

- **Built-in Knowledge Base:** Ships with 34 common Windows errors and BSOD stop codes (`Kernel-Power 41`, `Display 4101`, `nvlddmkm`, `WHEA-Logger`, `disk/NTFS`, `volmgr`, `MEMORY_MANAGEMENT`, `VIDEO_TDR_FAILURE`, `DRIVER_IRQL_NOT_LESS_OR_EQUAL`, etc.) with plain explanations, likely causes, and ordered steps to try.
- **Noise Filtering:** Hides harmless spam that shows up on nearly every healthy Windows PC (`DCOM 10016`, `DeviceSetupManager 131`, `Kernel-EventTracing`, `Schannel`).
- **Pure-Python Minidump Parser:** Reads `.dmp` files from `C:\Windows\Minidump` and `%LOCALAPPDATA%\CrashDumps` without needing WinDbg (supports both user-mode `MDMP` and kernel `PAGEDU64` / `PAGEDUMP` headers).
- **Windows Update Correlation:** Flags crashes and errors that showed up within 72 hours after a Windows Update (`Get-HotFix`).
- **Live Watch & Demo Mode:** Optionally polls for new events every 5 seconds in the background. Demo Mode loads realistic sample crashes so you can explore the app without touching real logs.
- **Dark / Light Themes & Live EN/TR Switching:** Toggle theme or language anytime from the bottom of the sidebar.
- **Anonymized Reports:** Export self-contained HTML or Markdown reports with optional redaction for usernames, hostnames, `C:\Users\...` paths, SIDs, emails, MACs, and IP addresses.
- **Smart UAC Handling:** Starts fine without admin privileges and shows a one-click *Relaunch as Admin* banner if `C:\Windows\Minidump` is locked.

---

### Optional Local LLM Support (Ollama / LM Studio)

If you want deeper commentary on a raw error message or crash dump, you can connect a local model running on your own PC. Prompts only hit `localhost`.

#### 1. Installing Ollama on Windows 10/11

Open Windows Terminal or PowerShell and run:

```powershell
winget install Ollama.Ollama
```

Or download the installer directly from [ollama.com/download](https://ollama.com/download).

Verify it's installed:

```powershell
ollama --version
```

> If `ollama` isn't recognized right after running `winget install`, close and reopen PowerShell so `PATH` refreshes.

#### 2. Recommended Lightweight Models

You don't need massive models for event logs and BSOD triage. These work fast and give practical answers:

| Model | Approx. Size | Pull Command | Best For |
| :--- | :---: | :--- | :--- |
| **`qwen2.5:3b`** | ~2.0 GB | `ollama pull qwen2.5:3b` | **Best lightweight starting point.** Fast on modest hardware, solid in both English and Turkish. |
| **`gemma3:4b`** | ~3.3 GB | `ollama pull gemma3:4b` | Very clear explanations if you have 4–6 GB VRAM or 8–16 GB RAM. |
| **`phi4-mini`** | ~2.5 GB | `ollama pull phi4-mini` | Strong at structured troubleshooting steps and Windows error codes. |
| **`qwen2.5:7b`** | ~4.7 GB | `ollama pull qwen2.5:7b` | Deeper root-cause analysis when you have 8 GB+ VRAM or 16 GB+ RAM. |
| **`llama3.2:3b`** | ~2.0 GB | `ollama pull llama3.2:3b` | Fast, lightweight English-first alternative. |

Example download:

```powershell
ollama pull qwen2.5:3b
```

#### 3. Connecting Inside WhyCrash

1. Click **Local AI** in the sidebar and choose **Ollama** or **LM Studio**.
2. Click **Test & Load Models** (or tap one of the recommended model chips to fill it in).
3. Keep **Anonymize username, hostname, paths, SIDs, and IPs** checked.
4. Hit **Save**, then use **Ask Local AI** inside the Events or BSOD inspector.

> For LM Studio, start the server under **Local Server** (default `http://localhost:1234/v1`) and select **LM Studio** inside WhyCrash.

---

### Downloads & Releases

- **GitHub Releases:** [Releases page](https://github.com/f0rlinux-git/WhyCrash/releases)
- **Versioned Archive Folder:** [`releases/v1.0.0/`](./releases/v1.0.0/)
  - `WhyCrash-v1.0.0-win64.zip` (`WhyCrash.exe`, `LICENSE`, `README.md`)
  - `WhyCrash-v1.0.0-win64.rar` (`WhyCrash.exe`, `LICENSE`, `README.md`)
  - `SHA256SUMS.txt`

---

### Windows Defender / Unsigned `.exe` Note

> **Note:** Unsigned PyInstaller `.exe` builds can occasionally trigger false-positive warnings in Windows Defender. You can verify the downloaded binary against the SHA-256 hash below, or build it yourself directly from source.

**WhyCrash v1.0.0 (`WhyCrash.exe`) SHA-256:**
```text
e20124a3f50abfa8a3c705a78263a32174fc390dace8752cede50c2037533cc6
```

Verify in PowerShell:

```powershell
Get-FileHash .\WhyCrash.exe -Algorithm SHA256
```

Or run / build from source:

```powershell
git clone https://github.com/f0rlinux-git/WhyCrash.git
cd WhyCrash
pip install -r requirements.txt

# Run from source
python main.py

# Try with synthetic demo data
python main.py --demo

# Build portable dist/WhyCrash.exe
python build_exe.py
```

---

### Developer & License

- **Developer:** [f0rlinux](https://github.com/f0rlinux-git)
- **License:** [MIT License](./LICENSE)
