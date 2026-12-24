<div align="center">

# WhyCrash

**Windows 10 / 11 için yerel çalışan Olay Günlüğü ve Mavi Ekran (BSOD) analiz aracı**  
*Local-first Windows 10 / 11 Event Log & BSOD Minidump analyzer (EN / TR / ES)*  
*Analizador local de Registros de Eventos y Minidump BSOD para Windows 10 / 11*

[![Version](https://img.shields.io/badge/Version-v1.2.0-6366f1?style=flat-square)](https://github.com/f0rlinux-git/WhyCrash/releases/tag/v1.2.0)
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
<h2 align="center">Ekran Görüntüleri · Screenshots · Capturas</h2>

<table>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış (Koyu Tema) · Overview (Dark) · Resumen (Oscuro)</strong><br><br>
      <img src="docs/screenshots/overview-dark.png" alt="WhyCrash Overview Dark" width="100%"><br>
      <sub><b>TR:</b> Sistem sağlık puanı, kritik olay/BSOD sayaçları, günlük trend grafiği ve son Windows güncellemeleri.<br><b>EN:</b> System health score, critical &amp; BSOD counters, daily trend chart, and recent Windows updates.<br><b>ES:</b> Puntuación de salud, contadores críticos/BSOD, tendencia diaria y actualizaciones recientes.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>Genel Bakış (Açık Tema) · Overview (Light) · Resumen (Claro)</strong><br><br>
      <img src="docs/screenshots/overview-light.png" alt="WhyCrash Overview Light" width="100%"><br>
      <sub><b>TR:</b> Tek tıkla açık tema, Canlı İzleme ve anlık EN / TR / ES dil menüsü.<br><b>EN:</b> One-click light theme, Live Watch, and instant EN / TR / ES language menu.<br><b>ES:</b> Tema claro con un clic, monitor en vivo y menú instantáneo EN / TR / ES.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Olaylar ve Tanı Paneli · Events &amp; Inspector · Eventos y Diagnóstico</strong><br><br>
      <img src="docs/screenshots/events-dark.png" alt="WhyCrash Events Inspector" width="100%"><br>
      <sub><b>TR:</b> Gruplanmış olaylar, gürültü filtresi, 65 kayıtlı bilgi bankası, çevrimdışı ham olay çevirisi ve YZ analizi.<br><b>EN:</b> Grouped events, noise filter, 65-entry KB, offline raw event translation, and AI analysis.<br><b>ES:</b> Eventos agrupados, filtro de ruido, base de 65 reglas, traducción sin conexión y análisis IA.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>BSOD ve Minidump · BSOD &amp; Minidump Parser</strong><br><br>
      <img src="docs/screenshots/bsod-minidumps.png" alt="WhyCrash BSOD Minidumps" width="100%"><br>
      <sub><b>TR:</b> <code>MDMP</code> ve çekirdek dökümlerden durdurma kodu, şüpheli sürücü, harici <code>.dmp</code> desteği ve WinDbg.<br><b>EN:</b> Stop code, suspected driver, external <code>.dmp</code> drag-and-drop, and optional WinDbg stack trace.<br><b>ES:</b> Código de detención, controlador sospechoso, volcados <code>.dmp</code> externos y WinDbg opcional.</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%" valign="top">
      <strong>Gemini API Ayarları · Gemini API Settings (BYOK)</strong><br><br>
      <img src="docs/screenshots/ai-settings-gemini.png" alt="WhyCrash Gemini API Settings" width="100%"><br>
      <sub><b>TR:</b> İsteğe bağlı Gemini API bağlantısı, kayıtlı/düzenlenebilir anahtar, doğrulama ve Vision destekli önerilen modeller.<br><b>EN:</b> Optional BYOK Gemini API setup, saved/editable key, verification, and Vision-ready model chips.<br><b>ES:</b> Configuración opcional de Gemini API (BYOK), clave guardada/editable y modelos con visión.</sub>
    </td>
    <td align="center" width="50%" valign="top">
      <strong>OpenRouter Ayarları · OpenRouter Settings (BYOK)</strong><br><br>
      <img src="docs/screenshots/ai-settings-openrouter.png" alt="WhyCrash OpenRouter Settings" width="100%"><br>
      <sub><b>TR:</b> Gerçek <code>/auth/key</code> doğrulaması ve canlı katalogdan seçilmiş ücretsiz teknik OpenRouter modelleri.<br><b>EN:</b> Real <code>/auth/key</code> verification and live-verified free technical OpenRouter model chips.<br><b>ES:</b> Verificación real <code>/auth/key</code> y modelos técnicos gratuitos verificados de OpenRouter.</sub>
    </td>
  </tr>
</table>

<p align="center">
  <strong>BSOD Fotoğraf Analizörü · BSOD Photo Analyzer · Analizador de fotos BSOD</strong><br><br>
  <img src="docs/screenshots/bsod-photo-analyzer.png" alt="WhyCrash BSOD Photo Analyzer" width="760"><br>
  <sub><b>TR:</b> Yerel Windows OCR ile mavi ekran fotoğrafından Stop Code ve sürücü okuma + düzenlenebilir KB eşleştirme + isteğe bağlı Vision YZ analizi.<br><b>EN:</b> Local Windows OCR reads Stop Code &amp; driver from BSOD photos with editable KB re-matching + optional Vision AI analysis.<br><b>ES:</b> Windows OCR local extrae el código y controlador de fotos BSOD con edición manual + análisis opcional con IA de visión.</sub>
</p>

---

<a id="turkce"></a>
## 🇹🇷 Türkçe

Bilgisayar kendi kendine kapanınca ya da mavi ekran verince Olay Görüntüleyici'de `Kernel-Power 41`, `0x00000116`, `BugCheck 1001` gibi karmaşık kayıtlar arasında kaybolmak yerine bunları tek ekranda, anlaşılır bir dille görmek için yazdım.

WhyCrash varsayılan olarak tamamen kendi bilgisayarında çalışır; dışarıya veya herhangi bir telemetri sunucusuna veri göndermez. Bulut YZ (OpenRouter / Gemini) özelliği ise tamamen isteğe bağlıdır ve yalnızca kendi API anahtarını girersen çalışır.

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
- **v1.2.0 paket içeriği (`releases/v1.2.0/`):** `WhyCrash.exe`, `WhyCrash-v1.2.0-win64.zip`, `WhyCrash-v1.2.0-win64.rar`, `SHA256SUMS.txt`

### Güvenlik ve Windows Defender Notu

> İmzalanmamış PyInstaller `.exe` dosyaları Windows Defender'da zaman zaman yanlış pozitif (false-positive) uyarı verebilir. Dosyanın bütünlüğünü aşağıdaki SHA-256 değeriyle doğrulayabilir ya da kaynak koddan kendin derleyebilirsin.

**WhyCrash v1.2.0 (`WhyCrash.exe`) SHA-256:**
```text
df2ef1acd7c9cddbeee74077ad9e6a9f5bd3973b88e650ecbbbe023d01e02515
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
- **SHA-256 (`WhyCrash.exe` v1.2.0):**
```text
df2ef1acd7c9cddbeee74077ad9e6a9f5bd3973b88e650ecbbbe023d01e02515
```
> Unsigned PyInstaller `.exe` builds can occasionally trigger false-positive warnings in Windows Defender. Verify with `Get-FileHash .\WhyCrash.exe -Algorithm SHA256` or run from source (`pip install -r requirements.txt && python main.py`).

---

<a id="espanol"></a>
## 🇪🇸 Español

Creé **WhyCrash** para que no tengas que buscar entre decenas de registros crípticos como `Kernel-Power 41`, `0x00000116` o `BugCheck 1001` en el Visor de eventos de Windows cada vez que tu PC se reinicia o muestra una pantalla azul. Todo aparece en una sola pantalla y en lenguaje claro (**Inglés, Turco y Español**).

Por defecto, todo funciona de forma local en tu equipo sin telemetría. Los proveedores de IA en la nube (OpenRouter / Gemini API) son totalmente opcionales (BYOK — usa tu propia clave) y solo envían texto anonimizado cuando tú lo activas.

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
- **SHA-256 (`WhyCrash.exe` v1.2.0):**
```text
df2ef1acd7c9cddbeee74077ad9e6a9f5bd3973b88e650ecbbbe023d01e02515
```
> Los ejecutables PyInstaller sin firmar pueden generar falsos positivos ocasionales en Windows Defender. Verifica el archivo con `Get-FileHash .\WhyCrash.exe -Algorithm SHA256` o ejecútalo desde el código fuente (`pip install -r requirements.txt && python main.py`).

---

### Proje Yapısı · Project Structure · Estructura

```text
WhyCrash/
├── main.py                     # Entry point, High-DPI, crash logger
├── core/
│   ├── utils.py                # PyInstaller paths, UAC, anonymizer
│   ├── i18n.py                 # Live EN / TR / ES translator
│   ├── event_reader.py         # Hidden PowerShell Get-WinEvent / Get-HotFix + Live Watch
│   ├── event_translator.py     # Offline TR <-> EN <-> ES raw event translator
│   ├── dump_scanner.py         # Pure-Python MDMP/PAGEDU64 parser + WinDbg & winget installer
│   ├── bsod_photo.py           # Native Windows.Media.Ocr BSOD photo parser
│   ├── analyzer.py             # Two-pass KB matcher, Health Score v2, kernel vs app dumps
│   ├── incident_engine.py      # Root-cause clustering & trilingual incident timelines
│   ├── update_analyzer.py      # WUA + HotFix merger, 72h impact & pending update checker
│   ├── driver_scanner.py       # GPU (NVIDIA/AMD/Intel) & PnP driver health scanner
│   ├── local_ai.py             # Ollama, LM Studio, OpenRouter & Gemini streaming/vision client
│   ├── reporter.py             # Anonymized HTML, Markdown & vector PDF exporter
│   └── demo_data.py            # Synthetic demo dataset
├── ui/
│   ├── main_window.py          # 5-view app shell (Overview, Events, BSOD, Updates, Drivers)
│   ├── incident_dialog.py      # Correlated incident details & clickable timeline modal
│   ├── updates_tab.py          # Windows Updates tab with category filters & 72h impact
│   ├── drivers_tab.py          # Featured GPU cards & searchable PnP driver inventory
│   ├── ai_dialog.py            # Local & BYOK Cloud AI settings dialog
│   ├── bsod_photo_dialog.py    # BSOD Photo Analyzer modal
│   ├── chart_widget.py         # QPainter daily trend chart
│   ├── icons.py                # Custom QPainter vector icon set
│   └── styles.py               # Dark & Light QSS themes
├── data/error_kb.json          # 65 audited trilingual (EN/TR/ES) diagnostic rules
├── locales/{en,tr,es}.json     # UI catalogs (348 keys x 3 languages)
├── docs/screenshots/           # Screenshots gallery
├── build_exe.py                # Icon generator & PyInstaller --onefile builder
└── LICENSE                     # MIT License
```

### Geliştirici & Lisans · Developer & License

- **Geliştirici / Developer / Desarrollador:** [f0rlinux](https://github.com/f0rlinux-git)
- **Lisans / License / Licencia:** [MIT License](./LICENSE)
