"""100% offline trilingual (TR <-> EN <-> ES) translator for Windows Event Log messages."""

from __future__ import annotations

import re
from typing import Callable

_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\ufeff]")

# (src_lang, compiled_pattern, replacer_by_lang)
_Replacer = Callable[[re.Match[str]], str]
_TemplateRule = tuple[str, re.Pattern[str], dict[str, _Replacer]]


def _lang_index(lang: str) -> int:
    if lang == "tr":
        return 0
    if lang == "es":
        return 2
    return 1


def _apply_regex(text: str, pattern: re.Pattern[str], repl: str | _Replacer) -> tuple[str, bool]:
    new_text = pattern.sub(repl, text)
    return new_text, new_text != text


# ---------------------------------------------------------------------------
# Bidirectional regex template rules
# ---------------------------------------------------------------------------

def _fmt_6008(lang: str) -> _Replacer:
    def _r(m: re.Match[str]) -> str:
        t = m.group(1).strip()
        d = (m.group(2) or "").strip()
        if lang == "tr":
            return (
                f"{t}, {d} tarihinde gerçekleşen önceki sistem kapanışı beklenmiyordu."
                if d
                else f"{t} saatinde gerçekleşen önceki sistem kapanışı beklenmiyordu."
            )
        if lang == "es":
            return (
                f"El apagado anterior del sistema a las {t} el {d} fue inesperado."
                if d
                else f"El apagado anterior del sistema a las {t} fue inesperado."
            )
        return (
            f"The previous system shutdown at {t} on {d} was unexpected."
            if d
            else f"The previous system shutdown at {t} was unexpected."
        )

    return _r


_DEFRAG_OPS: dict[str, tuple[str, str, str]] = {
    "yeniden kırpma": ("yeniden kırpma", "retrim", "el recorte"),
    "retrim": ("yeniden kırpma", "retrim", "el recorte"),
    "el recorte": ("yeniden kırpma", "retrim", "el recorte"),
    "en iyi duruma getirme": ("en iyi duruma getirme", "optimization", "la optimización"),
    "optimization": ("en iyi duruma getirme", "optimization", "la optimización"),
    "la optimización": ("en iyi duruma getirme", "optimization", "la optimización"),
    "birleştirme": ("birleştirme", "defragmentation", "la desfragmentación"),
    "defragmentation": ("birleştirme", "defragmentation", "la desfragmentación"),
    "la desfragmentación": ("birleştirme", "defragmentation", "la desfragmentación"),
    "analiz": ("analiz", "analysis", "el análisis"),
    "analysis": ("analiz", "analysis", "el análisis"),
    "el análisis": ("analiz", "analysis", "el análisis"),
    "slab birleştirme": ("slab birleştirme", "slab consolidation", "la consolidación de bloques"),
    "slab consolidation": ("slab birleştirme", "slab consolidation", "la consolidación de bloques"),
    "la consolidación de bloques": ("slab birleştirme", "slab consolidation", "la consolidación de bloques"),
}


def _map_defrag_op(raw_op: str, target_lang: str) -> str:
    key = re.sub(r"\s+", " ", raw_op.strip().lower())
    triple = _DEFRAG_OPS.get(key)
    if triple:
        return triple[_lang_index(target_lang)]
    return raw_op.strip()


def _fmt_defrag(lang: str, vol_group: int, op_group: int) -> _Replacer:
    def _r(m: re.Match[str]) -> str:
        vol = m.group(vol_group).strip()
        op = _map_defrag_op(m.group(op_group), lang)
        if lang == "tr":
            return f"Depolama iyileştiricisi {vol} üzerindeki {op} işlemini tamamlayamadı çünkü:"
        if lang == "es":
            return f"El optimizador de almacenamiento no pudo completar {op} en {vol} porque:"
        return f"The storage optimizer couldn't complete {op} on {vol} because:"

    return _r


def _fmt_dcom_10016(lang: str, scope_tr: bool = False) -> _Replacer:
    def _r(m: re.Match[str]) -> str:
        gd = m.groupdict()
        raw_scope = (gd.get("scope") or "").lower()
        is_app = (
            "uygulamaya" in raw_scope
            or "application" in raw_scope
            or "específico" in raw_scope
            or "específico" in raw_scope
            or scope_tr
        )
        if "makine" in raw_scope or "machine" in raw_scope or "predeterminada" in raw_scope:
            is_app = False

        clsid = gd["clsid"].strip()
        appid = (gd.get("appid") or "").strip()
        user = gd["user"].strip()
        sid = gd["sid"].strip()
        perm_raw = (gd.get("perm") or "").lower()
        is_launch = "başlatma" in perm_raw or "launch" in perm_raw or "inicio" in perm_raw

        if lang == "tr":
            scope = "Uygulamaya özgü" if is_app else "Makine varsayılanı"
            perm = "Yerel Başlatma" if is_launch else "Yerel Etkinleştirme"
            app_part = f" ve {appid} APPID'sine" if appid else ""
            return (
                f"{scope} izin ayarları, {clsid} CLSID'sine{app_part} sahip COM Sunucu "
                f"uygulaması için {user} (SID: {sid}) kullanıcısına {perm} izni vermiyor."
            )
        if lang == "es":
            scope = "específicos de la aplicación" if is_app else "predeterminados del equipo"
            perm = "Inicio local" if is_launch else "Activación local"
            app_part = f" y APPID {appid}" if appid else ""
            return (
                f"Los permisos {scope} no conceden permiso de {perm} para el servidor COM "
                f"con CLSID {clsid}{app_part} al usuario {user} (SID: {sid})."
            )
        scope = "application-specific" if is_app else "machine-default"
        perm = "Local Launch" if is_launch else "Local Activation"
        app_part = f" and APPID {appid}" if appid else ""
        return (
            f"The {scope} permission settings do not grant {perm} permission for the COM Server "
            f"application with CLSID {clsid}{app_part} to the user {user} (SID: {sid})."
        )

    return _r


def _fmt_1005(lang: str) -> _Replacer:
    def _r(m: re.Match[str]) -> str:
        path = m.group(1).strip()
        app = m.group(2).strip()
        if lang == "tr":
            return (
                f"Windows aşağıdakilerden biri nedeniyle {path} dosyasına erişemiyor: "
                f"ağ bağlantısı, disk veya depolama sürücüsü sorunu ya da disk yok. "
                f"Windows bu hata nedeniyle {app} uygulamasını kapattı."
            )
        if lang == "es":
            return (
                f"Windows no puede acceder al archivo {path} por una de estas razones: "
                f"problema de red, disco o controlador de almacenamiento, o disco ausente. "
                f"Windows cerró la aplicación {app} debido a este error."
            )
        return (
            f"Windows cannot access the file {path} for one of the following reasons: "
            f"a problem with the network connection, the disk, the storage drivers, or a missing disk. "
            f"Windows closed the program {app} because of this error."
        )

    return _r


_TEMPLATE_RULES: tuple[_TemplateRule, ...] = (
    # EventLog 6008 (unexpected shutdown, with or without date)
    (
        "tr",
        re.compile(
            r"(\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?)(?:\s*,\s*(\d{1,2}\.\d{1,2}\.\d{4}))?\s+"
            r"tarihinde\s+gerçekleşen\s+önceki\s+sistem\s+kapanışı\s+beklenmiyordu\.?",
            re.IGNORECASE,
        ),
        {"en": _fmt_6008("en"), "es": _fmt_6008("es")},
    ),
    (
        "en",
        re.compile(
            r"The\s+previous\s+system\s+shutdown\s+at\s+(\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?)"
            r"(?:\s+on\s+(\d{1,2}[./]\d{1,2}[./]\d{4}))?\s+was\s+unexpected\.?",
            re.IGNORECASE,
        ),
        {"tr": _fmt_6008("tr"), "es": _fmt_6008("es")},
    ),
    (
        "es",
        re.compile(
            r"El\s+apagado\s+anterior\s+del\s+sistema\s+a\s+las\s+(\d{1,2}:\d{2}:\d{2}(?:\s*[AP]M)?)"
            r"(?:\s+el\s+(\d{1,2}[./]\d{1,2}[./]\d{4}))?\s+fue\s+inesperado\.?",
            re.IGNORECASE,
        ),
        {"tr": _fmt_6008("tr"), "en": _fmt_6008("en")},
    ),
    # Display 4101 (GPU TDR recovery)
    (
        "tr",
        re.compile(
            r"Görüntü\s+sürücüsü\s+(\S+)\s+yanıt\s+vermeyi\s+kesti\s+ve\s+başarıyla\s+bu\s+durumdan\s+kurtuldu\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Display driver {m.group(1)} stopped responding and has successfully recovered.",
            "es": lambda m: f"El controlador de pantalla {m.group(1)} dejó de responder y se recuperó correctamente.",
        },
    ),
    (
        "en",
        re.compile(
            r"Display\s+driver\s+(\S+)\s+stopped\s+responding\s+and\s+has\s+successfully\s+recovered\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Görüntü sürücüsü {m.group(1)} yanıt vermeyi kesti ve başarıyla bu durumdan kurtuldu.",
            "es": lambda m: f"El controlador de pantalla {m.group(1)} dejó de responder y se recuperó correctamente.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+controlador\s+de\s+pantalla\s+(\S+)\s+dejó\s+de\s+responder\s+y\s+se\s+recuperó\s+correctamente\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Görüntü sürücüsü {m.group(1)} yanıt vermeyi kesti ve başarıyla bu durumdan kurtuldu.",
            "en": lambda m: f"Display driver {m.group(1)} stopped responding and has successfully recovered.",
        },
    ),
    # Application Hang 1002
    (
        "tr",
        re.compile(
            r"(\S+)\s+programının\s+(\S+)\s+sürümü\s*,?\s*Windows\s+ile\s+(?:birlikte\s+çalışmayı|etkileşimi)\s+durdurdu\s+ve\s+kapatıldı\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The program {m.group(1)} version {m.group(2)} stopped interacting with Windows and was closed.",
            "es": lambda m: f"El programa {m.group(1)} versión {m.group(2)} dejó de interactuar con Windows y se cerró.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+program\s+(\S+)\s+version\s+(\S+)\s+stopped\s+interacting\s+with\s+Windows\s+and\s+was\s+closed\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} programının {m.group(2)} sürümü Windows ile etkileşimi durdurdu ve kapatıldı.",
            "es": lambda m: f"El programa {m.group(1)} versión {m.group(2)} dejó de interactuar con Windows y se cerró.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+programa\s+(\S+)\s+versión\s+(\S+)\s+dejó\s+de\s+interactuar\s+con\s+Windows\s+y\s+se\s+cerró\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} programının {m.group(2)} sürümü Windows ile etkileşimi durdurdu ve kapatıldı.",
            "en": lambda m: f"The program {m.group(1)} version {m.group(2)} stopped interacting with Windows and was closed.",
        },
    ),
    # BugCheck 1001 (stops right after bugcheck parameters so tails translate separately)
    (
        "tr",
        re.compile(
            r"(?:Bu\s+)?[bB]ilgisayar\s+bir\s+hata\s+denetiminde[n]?\s+yeniden\s+başlatıldı\.\s*"
            r"(?:Yapılan\s+)?[hH]ata\s+denetimi:\s*(0x[0-9a-fA-F]+(?:\s*\([^)]*\))?\.?)",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The computer has rebooted from a bugcheck. The bugcheck was: {m.group(1)}",
            "es": lambda m: f"El equipo se reinició tras un error crítico (bugcheck). Código: {m.group(1)}",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+computer\s+has\s+rebooted\s+from\s+a\s+bugcheck\.\s*The\s+bugcheck\s+was:\s*"
            r"(0x[0-9a-fA-F]+(?:\s*\([^)]*\))?\.?)",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Bilgisayar bir hata denetiminden yeniden başlatıldı. Hata denetimi: {m.group(1)}",
            "es": lambda m: f"El equipo se reinició tras un error crítico (bugcheck). Código: {m.group(1)}",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+equipo\s+se\s+reinició\s+(?:tras\s+un\s+error\s+crítico\s+\(bugcheck\)\.\s*Código:|"
            r"después\s+de\s+una\s+comprobación\s+de\s+errores\.\s*La\s+comprobación\s+de\s+errores\s+fue:)\s*"
            r"(0x[0-9a-fA-F]+(?:\s*\([^)]*\))?\.?)",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Bilgisayar bir hata denetiminden yeniden başlatıldı. Hata denetimi: {m.group(1)}",
            "en": lambda m: f"The computer has rebooted from a bugcheck. The bugcheck was: {m.group(1)}",
        },
    ),
    # Windows Update 20
    (
        "tr",
        re.compile(
            r"Yükleme\s+Hatası:\s*Windows\s*,?\s*(?:şu|aşağıdaki)\s+güncelleştirmeyi\s+(0x[0-9a-fA-F]+)\s+hatası\s+ile\s+yükleyemedi:\s*([^\n]+)",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Installation Failure: Windows failed to install the following update with error {m.group(1)}: {m.group(2)}",
            "es": lambda m: f"Error de instalación: Windows no pudo instalar la siguiente actualización con el error {m.group(1)}: {m.group(2)}",
        },
    ),
    (
        "en",
        re.compile(
            r"Installation\s+Failure:\s*Windows\s+failed\s+to\s+install\s+the\s+following\s+update\s+with\s+error\s+(0x[0-9a-fA-F]+):\s*([^\n]+)",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Yükleme Hatası: Windows, şu güncelleştirmeyi {m.group(1)} hatası ile yükleyemedi: {m.group(2)}",
            "es": lambda m: f"Error de instalación: Windows no pudo instalar la siguiente actualización con el error {m.group(1)}: {m.group(2)}",
        },
    ),
    (
        "es",
        re.compile(
            r"Error\s+de\s+instalación:\s*Windows\s+no\s+pudo\s+instalar\s+la\s+siguiente\s+actualización\s+con\s+el\s+error\s+(0x[0-9a-fA-F]+):\s*([^\n]+)",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Yükleme Hatası: Windows, şu güncelleştirmeyi {m.group(1)} hatası ile yükleyemedi: {m.group(2)}",
            "en": lambda m: f"Installation Failure: Windows failed to install the following update with error {m.group(1)}: {m.group(2)}",
        },
    ),
    # DNS Client 1014
    (
        "tr",
        re.compile(
            r"(\S+)\s+adı\s+için\s+ad\s+çözümleme\s+yapılandırılan\s+DNS\s+sunucularının\s+hiçbirinden\s+yanıt\s+gelmedikten\s+sonra\s+zaman\s+aşımına\s+uğradı\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Name resolution for the name {m.group(1)} timed out after none of the configured DNS servers responded.",
            "es": lambda m: f"La resolución de nombres para {m.group(1)} agotó el tiempo de espera porque ningún servidor DNS configurado respondió.",
        },
    ),
    (
        "en",
        re.compile(
            r"Name\s+resolution\s+for\s+the\s+name\s+(\S+)\s+timed\s+out\s+after\s+none\s+of\s+the\s+configured\s+DNS\s+servers\s+responded\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} adı için ad çözümleme yapılandırılan DNS sunucularının hiçbirinden yanıt gelmedikten sonra zaman aşımına uğradı.",
            "es": lambda m: f"La resolución de nombres para {m.group(1)} agotó el tiempo de espera porque ningún servidor DNS configurado respondió.",
        },
    ),
    (
        "es",
        re.compile(
            r"La\s+resolución\s+de\s+nombres\s+para\s+(\S+)\s+agotó\s+el\s+tiempo\s+de\s+espera\s+porque\s+ningún\s+servidor\s+DNS\s+configurado\s+respondió\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} adı için ad çözümleme yapılandırılan DNS sunucularının hiçbirinden yanıt gelmedikten sonra zaman aşımına uğradı.",
            "en": lambda m: f"Name resolution for the name {m.group(1)} timed out after none of the configured DNS servers responded.",
        },
    ),
    # Kernel-Boot 29 (Fast Startup failure)
    (
        "tr",
        re.compile(
            r"Windows\s*,\s*(0x[0-9a-fA-F]+)\s+hata\s+durumuyla\s+hızlı\s+başlatma\s+yapamadı\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Windows failed fast startup with error status: {m.group(1)}.",
            "es": lambda m: f"Windows no pudo realizar el inicio rápido con el estado de error: {m.group(1)}.",
        },
    ),
    (
        "en",
        re.compile(
            r"Windows\s+failed\s+fast\s+startup\s+with\s+error\s+status\s*:?\s*(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Windows, {m.group(1)} hata durumuyla hızlı başlatma yapamadı.",
            "es": lambda m: f"Windows no pudo realizar el inicio rápido con el estado de error: {m.group(1)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"(?:Error\s+de\s+Windows\s+en\s+el\s+inicio\s+rápido|Windows\s+no\s+pudo\s+realizar\s+el\s+inicio\s+rápido)\s+"
            r"con\s+el\s+estado\s+de\s+error\s*:?\s*(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Windows, {m.group(1)} hata durumuyla hızlı başlatma yapamadı.",
            "en": lambda m: f"Windows failed fast startup with error status: {m.group(1)}.",
        },
    ),
    # Security-SPP 1029
    (
        "tr",
        re.compile(
            r"Lisans\s+kullanılırken\s+ayrıntılı\s+hata\s+bilgileri\s+alınamıyor\.\s*Son\s+hata\s+(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Cannot obtain detailed error information while consuming license. Last error {m.group(1)}.",
            "es": lambda m: f"No se pudo obtener información detallada del error al usar la licencia. Último error {m.group(1)}.",
        },
    ),
    (
        "en",
        re.compile(
            r"(?:Failed\s+to|Cannot)\s+obtain\s+detailed\s+error\s+information\s+(?:while|when)\s+consuming\s+license\.\s*Last\s+error\s+(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Lisans kullanılırken ayrıntılı hata bilgileri alınamıyor. Son hata {m.group(1)}.",
            "es": lambda m: f"No se pudo obtener información detallada del error al usar la licencia. Último error {m.group(1)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"No\s+se\s+pudo\s+obtener\s+información\s+detallada\s+del\s+error\s+al\s+usar\s+la\s+licencia\.\s*Último\s+error\s+(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Lisans kullanılırken ayrıntılı hata bilgileri alınamıyor. Son hata {m.group(1)}.",
            "en": lambda m: f"Cannot obtain detailed error information while consuming license. Last error {m.group(1)}.",
        },
    ),
    # Defrag 264
    (
        "tr",
        re.compile(
            r"Depolama\s+iyileştiricisi\s+(.+?)\s+üzerindeki\s+"
            r"(yeniden\s+kırpma|en\s+iyi\s+duruma\s+getirme|birleştirme|analiz|slab\s+birleştirme)\s+"
            r"işlemini\s+tamamlayamadı\s+çünkü:",
            re.IGNORECASE,
        ),
        {
            "en": _fmt_defrag("en", 1, 2),
            "es": _fmt_defrag("es", 1, 2),
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+storage\s+optimizer\s+couldn't\s+complete\s+"
            r"(retrim|optimization|defragmentation|analysis|slab\s+consolidation)\s+"
            r"on\s+(.+?)\s+because:",
            re.IGNORECASE,
        ),
        {
            "tr": _fmt_defrag("tr", 2, 1),
            "es": _fmt_defrag("es", 2, 1),
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+optimizador\s+de\s+almacenamiento\s+no\s+pudo\s+completar\s+"
            r"(el\s+recorte|la\s+optimización|la\s+desfragmentación|el\s+análisis|la\s+consolidación\s+de\s+bloques)\s+"
            r"en\s+(.+?)\s+porque:",
            re.IGNORECASE,
        ),
        {
            "tr": _fmt_defrag("tr", 2, 1),
            "en": _fmt_defrag("en", 2, 1),
        },
    ),
    # Kernel-PnP 219
    (
        "tr",
        re.compile(
            r"^(.+?)\s+aygıtı\s+için\s+(\S+)\s+sürücüsü\s+yüklenemedi\.?$",
            re.IGNORECASE | re.MULTILINE,
        ),
        {
            "en": lambda m: f"The driver {m.group(2)} failed to load for the device {m.group(1)}.",
            "es": lambda m: f"El controlador {m.group(2)} no pudo cargarse para el dispositivo {m.group(1)}.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+driver\s+(\S+)\s+failed\s+to\s+load\s+for\s+the\s+device\s+([^\n]+?)\.?$",
            re.IGNORECASE | re.MULTILINE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} aygıtı için {m.group(1)} sürücüsü yüklenemedi.",
            "es": lambda m: f"El controlador {m.group(1)} no pudo cargarse para el dispositivo {m.group(2)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+controlador\s+(\S+)\s+no\s+pudo\s+cargarse\s+para\s+el\s+dispositivo\s+([^\n]+?)\.?$",
            re.IGNORECASE | re.MULTILINE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} aygıtı için {m.group(1)} sürücüsü yüklenemedi.",
            "en": lambda m: f"The driver {m.group(1)} failed to load for the device {m.group(2)}.",
        },
    ),
    # Time-Service 134
    (
        "en",
        re.compile(
            r"NtpClient\s+was\s+unable\s+to\s+set\s+a\s+manual\s+peer\s+to\s+use\s+as\s+a\s+time\s+source\s+"
            r"because\s+of\s+DNS\s+resolution\s+error\s+on\s+'([^']+)'\.\s*"
            r"NtpClient\s+will\s+try\s+again\s+in\s+(\d+)\s+minutes\s+and\s+double\s+the\s+reattempt\s+interval\s+thereafter\.\s*"
            r"The\s+error\s+was:",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"NtpClient, '{m.group(1)}' üzerindeki DNS çözümleme hatası nedeniyle zaman kaynağı olarak "
                f"manuel eş ayarlayamadı. {m.group(2)} dakika sonra tekrar deneyecek ve ardından aralığı "
                f"iki katına çıkaracaktır. Hata:"
            ),
            "es": lambda m: (
                f"NtpClient no pudo configurar '{m.group(1)}' como servidor de hora manual por un error DNS. "
                f"Reintentará en {m.group(2)} minutos y luego duplicará el intervalo. Error:"
            ),
        },
    ),
    (
        "tr",
        re.compile(
            r"NtpClient,\s*'([^']+)'\s+üzerindeki\s+DNS\s+çözümleme\s+hatası\s+nedeniyle\s+zaman\s+kaynağı\s+olarak\s+"
            r"(?:manuel|el\s+ile)\s+eş\s+ayarlayamadı\.\s*(?:NtpClient\s+)?(\d+)\s+dakika\s+sonra\s+(?:tekrar|yeniden)\s+"
            r"deneyecek\s+ve\s+ardından\s+(?:yeniden\s+deneme\s+)?aralığ[ıi]n?[ıi]\s+iki\s+katına\s+çıkaracaktır\.\s*Hata:",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"NtpClient could not configure '{m.group(1)}' as a manual time source due to a DNS error. "
                f"It will retry in {m.group(2)} minutes and double the interval thereafter. Error:"
            ),
            "es": lambda m: (
                f"NtpClient no pudo configurar '{m.group(1)}' como servidor de hora manual por un error DNS. "
                f"Reintentará en {m.group(2)} minutos y luego duplicará el intervalo. Error:"
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"NtpClient\s+no\s+pudo\s+configurar\s+'([^']+)'\s+como\s+servidor\s+de\s+hora\s+manual\s+por\s+un\s+error\s+DNS\.\s*"
            r"Reintentará\s+en\s+(\d+)\s+minutos\s+y\s+luego\s+duplicará\s+el\s+intervalo\.\s*Error:",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"NtpClient, '{m.group(1)}' üzerindeki DNS çözümleme hatası nedeniyle zaman kaynağı olarak "
                f"manuel eş ayarlayamadı. {m.group(2)} dakika sonra tekrar deneyecek ve ardından aralığı "
                f"iki katına çıkaracaktır. Hata:"
            ),
            "en": lambda m: (
                f"NtpClient could not configure '{m.group(1)}' as a manual time source due to a DNS error. "
                f"It will retry in {m.group(2)} minutes and double the interval thereafter. Error:"
            ),
        },
    ),
    # Time-Service 52
    (
        "en",
        re.compile(
            r"The\s+time\s+service\s+has\s+set\s+the\s+time\s+with\s+offset\s+(-?\d+)\s+seconds\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Saat hizmeti, saati {m.group(1)} saniye farkla ayarladı.",
            "es": lambda m: f"El servicio de hora ajustó el reloj con un desfase de {m.group(1)} segundos.",
        },
    ),
    (
        "tr",
        re.compile(
            r"Saat\s+hizmeti,\s+saati\s+(-?\d+)\s+saniye\s+farkla\s+ayarladı\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The time service has set the time with offset {m.group(1)} seconds.",
            "es": lambda m: f"El servicio de hora ajustó el reloj con un desfase de {m.group(1)} segundos.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+servicio\s+de\s+hora\s+ajustó\s+el\s+reloj\s+con\s+un\s+desfase\s+de\s+(-?\d+)\s+segundos\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Saat hizmeti, saati {m.group(1)} saniye farkla ayarladı.",
            "en": lambda m: f"The time service has set the time with offset {m.group(1)} seconds.",
        },
    ),
    # Time-Service 34
    (
        "en",
        re.compile(
            r"The\s+time\s+service\s+has\s+detected\s+that\s+the\s+system\s+time\s+needs\s+to\s+be\s+changed\s+by\s+(-?\d+)\s+seconds\.\s*"
            r"The\s+time\s+service\s+will\s+not\s+change\s+the\s+system\s+time\s+by\s+more\s+than\s+(\d+)\s+seconds\.\s*"
            r"Verify\s+that\s+your\s+time\s+and\s+time\s+zone\s+are\s+correct,\s+and\s+that\s+the\s+time\s+source\s+(.+?)\s+is\s+working\s+properly\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"Saat hizmeti, sistem saatinin {m.group(1)} saniye değiştirilmesi gerektiğini algıladı "
                f"(izin verilen en fazla fark: {m.group(2)} sn). Saatinizin, saat diliminizin ve "
                f"'{m.group(3)}' zaman kaynağının doğru çalıştığını doğrulayın."
            ),
            "es": lambda m: (
                f"El servicio de hora detectó que el reloj necesita un ajuste de {m.group(1)} segundos "
                f"(límite máximo: {m.group(2)} s). Verifique la hora, la zona horaria y el origen '{m.group(3)}'."
            ),
        },
    ),
    (
        "tr",
        re.compile(
            r"Saat\s+hizmeti,\s+sistem\s+saatinin\s+(-?\d+)\s+saniye\s+değiştirilmesi\s+gerektiğini\s+algıladı\s*"
            r"\(izin\s+verilen\s+en\s+fazla\s+fark:\s*(\d+)\s*sn\)\.\s*Saatinizin,\s+saat\s+diliminizin\s+ve\s+"
            r"'([^']+)'\s+zaman\s+kaynağının\s+doğru\s+çalıştığını\s+doğrulayın\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"Time service detected that system time needs a {m.group(1)}-second adjustment "
                f"(max allowed: {m.group(2)} s). Verify your clock, time zone, and source '{m.group(3)}'."
            ),
            "es": lambda m: (
                f"El servicio de hora detectó que el reloj necesita un ajuste de {m.group(1)} segundos "
                f"(límite máximo: {m.group(2)} s). Verifique la hora, la zona horaria y el origen '{m.group(3)}'."
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+servicio\s+de\s+hora\s+detectó\s+que\s+el\s+reloj\s+necesita\s+un\s+ajuste\s+de\s+(-?\d+)\s+segundos\s*"
            r"\(límite\s+máximo:\s*(\d+)\s*s\)\.\s*Verifique\s+la\s+hora,\s+la\s+zona\s+horaria\s+y\s+el\s+origen\s+'([^']+)'\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"Saat hizmeti, sistem saatinin {m.group(1)} saniye değiştirilmesi gerektiğini algıladı "
                f"(izin verilen en fazla fark: {m.group(2)} sn). Saatinizin, saat diliminizin ve "
                f"'{m.group(3)}' zaman kaynağının doğru çalıştığını doğrulayın."
            ),
            "en": lambda m: (
                f"Time service detected that system time needs a {m.group(1)}-second adjustment "
                f"(max allowed: {m.group(2)} s). Verify your clock, time zone, and source '{m.group(3)}'."
            ),
        },
    ),
    # SCM 7000 (failed to start)
    (
        "tr",
        re.compile(r"(.+?)\s+hizmeti?\s+şu\s+hata\s+nedeniyle\s+başlatılamadı:", re.IGNORECASE),
        {
            "en": lambda m: f"The {m.group(1)} service failed to start due to the following error:",
            "es": lambda m: f"El servicio {m.group(1)} no pudo iniciarse debido al siguiente error:",
        },
    ),
    (
        "en",
        re.compile(r"The\s+(.+?)\s+service\s+failed\s+to\s+start\s+due\s+to\s+the\s+following\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti şu hata nedeniyle başlatılamadı:",
            "es": lambda m: f"El servicio {m.group(1)} no pudo iniciarse debido al siguiente error:",
        },
    ),
    (
        "es",
        re.compile(r"El\s+servicio\s+(.+?)\s+no\s+pudo\s+iniciarse\s+debido\s+al\s+siguiente\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti şu hata nedeniyle başlatılamadı:",
            "en": lambda m: f"The {m.group(1)} service failed to start due to the following error:",
        },
    ),
    # SCM 7023 (terminated with error)
    (
        "tr",
        re.compile(r"(.+?)\s+hizmeti?\s+şu\s+hata\s+ile\s+sona\s+erdi:", re.IGNORECASE),
        {
            "en": lambda m: f"The {m.group(1)} service terminated with the following error:",
            "es": lambda m: f"El servicio {m.group(1)} terminó con el siguiente error:",
        },
    ),
    (
        "en",
        re.compile(r"The\s+(.+?)\s+service\s+terminated\s+with\s+the\s+following\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti şu hata ile sona erdi:",
            "es": lambda m: f"El servicio {m.group(1)} terminó con el siguiente error:",
        },
    ),
    (
        "es",
        re.compile(r"El\s+servicio\s+(.+?)\s+terminó\s+con\s+el\s+siguiente\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti şu hata ile sona erdi:",
            "en": lambda m: f"The {m.group(1)} service terminated with the following error:",
        },
    ),
    # SCM 7009 (timeout)
    (
        "tr",
        re.compile(
            r"(.+?)\s+hizmetinin\s+bağlanması\s+beklenirken\s+zaman\s+aşımı\s*\((\d+)\s*milisaniye\)\s*oluştu\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"A timeout was reached ({m.group(2)} milliseconds) while waiting for the {m.group(1)} service to connect.",
            "es": lambda m: f"Se alcanzó el tiempo de espera ({m.group(2)} milisegundos) al esperar la conexión del servicio {m.group(1)}.",
        },
    ),
    (
        "en",
        re.compile(
            r"A\s+timeout\s+was\s+reached\s*\((\d+)\s*milliseconds\)\s+while\s+waiting\s+for\s+the\s+(.+?)\s+service\s+to\s+connect\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} hizmetinin bağlanması beklenirken zaman aşımı ({m.group(1)} milisaniye) oluştu.",
            "es": lambda m: f"Se alcanzó el tiempo de espera ({m.group(1)} milisegundos) al esperar la conexión del servicio {m.group(2)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"Se\s+alcanzó\s+el\s+tiempo\s+de\s+espera\s*\((\d+)\s*milisegundos\)\s+al\s+esperar\s+la\s+conexión\s+del\s+servicio\s+(.+?)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} hizmetinin bağlanması beklenirken zaman aşımı ({m.group(1)} milisaniye) oluştu.",
            "en": lambda m: f"A timeout was reached ({m.group(1)} milliseconds) while waiting for the {m.group(2)} service to connect.",
        },
    ),
    # SCM 7006 (ScRegSetValueExW)
    (
        "tr",
        re.compile(r"(\S+)\s+çağrısı,\s+(\S+)\s+için\s+şu\s+hata\s+ile\s+başarısız\s+oldu:", re.IGNORECASE),
        {
            "en": lambda m: f"The {m.group(1)} call failed for {m.group(2)} with the following error:",
            "es": lambda m: f"Error en la llamada {m.group(1)} para {m.group(2)} con el siguiente error:",
        },
    ),
    (
        "en",
        re.compile(r"The\s+(\S+)\s+call\s+failed\s+for\s+(\S+)\s+with\s+the\s+following\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} çağrısı, {m.group(2)} için şu hata ile başarısız oldu:",
            "es": lambda m: f"Error en la llamada {m.group(1)} para {m.group(2)} con el siguiente error:",
        },
    ),
    (
        "es",
        re.compile(r"Error\s+en\s+la\s+llamada\s+(\S+)\s+para\s+(\S+)\s+con\s+el\s+siguiente\s+error:", re.IGNORECASE),
        {
            "tr": lambda m: f"{m.group(1)} çağrısı, {m.group(2)} için şu hata ile başarısız oldu:",
            "en": lambda m: f"The {m.group(1)} call failed for {m.group(2)} with the following error:",
        },
    ),
    # SCM 7031 / 7034 (terminated unexpectedly)
    (
        "tr",
        re.compile(
            r"(.+?)\s+hizmeti\s+beklenme(?:yen\s+bir\s+şekilde\s+sonlandırıldı|dik\s+şekilde\s+sona\s+erdi)\.\s*"
            r"Bu\s+durum\s+(\d+)\s+defa\s+oluştu\.",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The {m.group(1)} service terminated unexpectedly. It has done this {m.group(2)} time(s).",
            "es": lambda m: f"El servicio {m.group(1)} terminó inesperadamente. Esto ha ocurrido {m.group(2)} vez/veces.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+(.+?)\s+service\s+terminated\s+unexpectedly\.\s*It\s+has\s+done\s+this\s+(\d+)\s+time\(s\)\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti beklenmedik şekilde sona erdi. Bu durum {m.group(2)} defa oluştu.",
            "es": lambda m: f"El servicio {m.group(1)} terminó inesperadamente. Esto ha ocurrido {m.group(2)} vez/veces.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+servicio\s+(.+?)\s+terminó\s+inesperadamente\.\s*Esto\s+ha\s+ocurrido\s+(\d+)\s+vez/veces\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} hizmeti beklenmedik şekilde sona erdi. Bu durum {m.group(2)} defa oluştu.",
            "en": lambda m: f"The {m.group(1)} service terminated unexpectedly. It has done this {m.group(2)} time(s).",
        },
    ),
    # SCM 7031 corrective action tail
    (
        "tr",
        re.compile(
            r"(\d+)\s+milisaniye\s+içinde\s+şu\s+düzeltme\s+eylemi\s+uygulanacak:\s*Hizmeti\s+yeniden\s+başlat\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The following corrective action will be taken in {m.group(1)} milliseconds: Restart the service.",
            "es": lambda m: f"Se realizará la siguiente acción correctiva en {m.group(1)} milisegundos: Reiniciar el servicio.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+following\s+corrective\s+action\s+will\s+be\s+taken\s+in\s+(\d+)\s+milliseconds:\s*Restart\s+the\s+service\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} milisaniye içinde şu düzeltme eylemi uygulanacak: Hizmeti yeniden başlat.",
            "es": lambda m: f"Se realizará la siguiente acción correctiva en {m.group(1)} milisegundos: Reiniciar el servicio.",
        },
    ),
    (
        "es",
        re.compile(
            r"Se\s+realizará\s+la\s+siguiente\s+acción\s+correctiva\s+en\s+(\d+)\s+milisegundos:\s*Reiniciar\s+el\s+servicio\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} milisaniye içinde şu düzeltme eylemi uygulanacak: Hizmeti yeniden başlat.",
            "en": lambda m: f"The following corrective action will be taken in {m.group(1)} milliseconds: Restart the service.",
        },
    ),
    # SCM 7038 (logon failure)
    (
        "tr",
        re.compile(
            r"Aşağıdaki\s+hata\s+nedeniyle,\s+(.+?)\s+hizmeti\s+yapılandırılmış\s+olan\s+parolayla\s+(.+?)\s+olarak\s+oturum\s+açamadı:",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"The {m.group(1)} service was unable to log on as {m.group(2)} "
                f"with the currently configured password due to the following error:"
            ),
            "es": lambda m: (
                f"El servicio {m.group(1)} no pudo iniciar sesión como {m.group(2)} "
                f"con la contraseña configurada actualmente debido al siguiente error:"
            ),
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+(.+?)\s+service\s+was\s+unable\s+to\s+log\s+on\s+as\s+(.+?)\s+with\s+the\s+currently\s+"
            r"configured\s+password\s+due\s+to\s+the\s+following\s+error:",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Aşağıdaki hata nedeniyle, {m.group(1)} hizmeti yapılandırılmış olan parolayla {m.group(2)} olarak oturum açamadı:",
            "es": lambda m: (
                f"El servicio {m.group(1)} no pudo iniciar sesión como {m.group(2)} "
                f"con la contraseña configurada actualmente debido al siguiente error:"
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+servicio\s+(.+?)\s+no\s+pudo\s+iniciar\s+sesión\s+como\s+(.+?)\s+con\s+la\s+contraseña\s+"
            r"configurada\s+actualmente\s+debido\s+al\s+siguiente\s+error:",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Aşağıdaki hata nedeniyle, {m.group(1)} hizmeti yapılandırılmış olan parolayla {m.group(2)} olarak oturum açamadı:",
            "en": lambda m: (
                f"The {m.group(1)} service was unable to log on as {m.group(2)} "
                f"with the currently configured password due to the following error:"
            ),
        },
    ),
    # DistributedCOM 10010
    (
        "tr",
        re.compile(
            r"(\S+)\s+sunucusu\s+belirtilen\s+zaman\s+aşımı\s+süresi\s+içinde\s+DCOM'a\s+kayıt\s+(?:yaptıramadı|olmadı)\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The server {m.group(1)} did not register with DCOM within the required timeout.",
            "es": lambda m: f"El servidor {m.group(1)} no se registró con DCOM dentro del tiempo de espera requerido.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+server\s+(\S+)\s+did\s+not\s+register\s+with\s+DCOM\s+within\s+the\s+required\s+timeout\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} sunucusu belirtilen zaman aşımı süresi içinde DCOM'a kayıt yaptıramadı.",
            "es": lambda m: f"El servidor {m.group(1)} no se registró con DCOM dentro del tiempo de espera requerido.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+servidor\s+(\S+)\s+no\s+se\s+registró\s+con\s+DCOM\s+dentro\s+del\s+tiempo\s+de\s+espera\s+requerido\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(1)} sunucusu belirtilen zaman aşımı süresi içinde DCOM'a kayıt yaptıramadı.",
            "en": lambda m: f"The server {m.group(1)} did not register with DCOM within the required timeout.",
        },
    ),
    # DistributedCOM 10016 (full Turkish real format, multiline)
    (
        "tr",
        re.compile(
            r"(?P<scope>uygulamaya\s+özgü|makine\s+varsayılanı)\s+izin\s+ayarları\s+"
            r"(?P<clsid>\{[0-9A-Fa-f-]+\})\s+CLSID'sine\s+ve\s+"
            r"(?P<appid>\{[0-9A-Fa-f-]+\})\s+APPID'sine\s+sahip\s+COM\s+Sunucu\s+uygulaması\s+için,\s*"
            r"[^()]*?\([^)]*\)\s+uygulama\s+kapsayıcısında\s+çalışan\s+.+?\s+adresindeki\s+"
            r"SID\s+değeri\s*\((?P<sid>[^)]+)\)\s+olan\s+(?P<user>\S+)\s+kullanıcısına\s+"
            r"(?P<perm>Yerel\s+(?:Etkinleştirme|Başlatma))\s+izni\s+vermiyor\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": _fmt_dcom_10016("en"),
            "es": _fmt_dcom_10016("es"),
        },
    ),
    # DistributedCOM 10016 (EN demo / concise / full format)
    (
        "en",
        re.compile(
            r"The\s+(?P<scope>application-specific|machine-default)\s+permission\s+settings\s+do\s+not\s+grant\s+"
            r"(?P<perm>Local\s+(?:Activation|Launch))\s+permission\s+for\s+the\s+COM\s+Server\s+application\s+"
            r"with\s+CLSID\s+(?P<clsid>\{[0-9A-Fa-f-]+\})(?:\s+and\s+APPID\s+(?P<appid>\{[0-9A-Fa-f-]+\}))?\s+"
            r"to\s+the\s+user\s+(?P<user>\S+)\s+(?:\()?SID:?\s*\((?P<sid>[^)]+)\)\)?\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": _fmt_dcom_10016("tr"),
            "es": _fmt_dcom_10016("es"),
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+(?P<scope>application-specific|machine-default)\s+permission\s+settings\s+do\s+not\s+grant\s+"
            r"(?P<perm>Local\s+(?:Activation|Launch))\s+permission\s+for\s+the\s+COM\s+Server\s+application\s+"
            r"with\s+CLSID\s+(?P<clsid>\{[0-9A-Fa-f-]+\})(?:\s+and\s+APPID\s+(?P<appid>\{[0-9A-Fa-f-]+\}))?\s+"
            r"to\s+the\s+user\s+(?P<user>\S+)\s+SID\s*\((?P<sid>[^)]+)\)\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": _fmt_dcom_10016("tr"),
            "es": _fmt_dcom_10016("es"),
        },
    ),
    # Translated normalized DCOM 10016 (TR <-> ES <-> EN round-trip)
    (
        "tr",
        re.compile(
            r"(?P<scope>Uygulamaya\s+özgü|Makine\s+varsayılanı)\s+izin\s+ayarları,\s*"
            r"(?P<clsid>\{[0-9A-Fa-f-]+\})\s+CLSID'sine(?:\s+ve\s+(?P<appid>\{[0-9A-Fa-f-]+\})\s+APPID'sine)?\s+"
            r"sahip\s+COM\s+Sunucu\s+uygulaması\s+için\s+(?P<user>\S+)\s+\(SID:\s*(?P<sid>[^)]+)\)\s+"
            r"kullanıcısına\s+(?P<perm>Yerel\s+(?:Etkinleştirme|Başlatma))\s+izni\s+vermiyor\.?",
            re.IGNORECASE,
        ),
        {
            "en": _fmt_dcom_10016("en"),
            "es": _fmt_dcom_10016("es"),
        },
    ),
    (
        "es",
        re.compile(
            r"Los\s+permisos\s+(?P<scope>específicos\s+de\s+la\s+aplicación|predeterminados\s+del\s+equipo)\s+"
            r"no\s+conceden\s+permiso\s+de\s+(?P<perm>(?:Activación|Inicio)\s+local)\s+para\s+el\s+servidor\s+COM\s+"
            r"con\s+CLSID\s+(?P<clsid>\{[0-9A-Fa-f-]+\})(?:\s+y\s+APPID\s+(?P<appid>\{[0-9A-Fa-f-]+\}))?\s+"
            r"al\s+usuario\s+(?P<user>\S+)\s+\(SID:\s*(?P<sid>[^)]+)\)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": _fmt_dcom_10016("tr"),
            "en": _fmt_dcom_10016("en"),
        },
    ),
    # Kernel-General 5 (Registry Hive Recovered)
    (
        "tr",
        re.compile(
            r"\{Kayıt\s+Defteri\s+Kovanı\s+Kurtarıldı\}\s*Kayıt\s+defteri\s+kovanı\s*\(dosya\):\s*"
            r"'([^']+)'\s+bozuldu\s+ve\s+kurtarıldı\.\s*Bazı\s+veriler\s+kaybolmuş\s+olabilir\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"{{Registry Hive Recovered}} Registry hive (file): '{m.group(1)}' was corrupted "
                f"and has been recovered. Some data may have been lost."
            ),
            "es": lambda m: (
                f"{{Subárbol del Registro recuperado}} Archivo del registro: '{m.group(1)}' estaba dañado "
                f"y se recuperó. Es posible que se hayan perdido algunos datos."
            ),
        },
    ),
    (
        "en",
        re.compile(
            r"\{Registry\s+Hive\s+Recovered\}\s*Registry\s+hive\s*\(file\):\s*'([^']+)'\s+"
            r"was\s+corrupted\s+and\s+(?:it\s+)?has\s+been\s+recovered\.\s*Some\s+data\s+(?:might|may)\s+have\s+been\s+lost\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"{{Kayıt Defteri Kovanı Kurtarıldı}} Kayıt defteri kovanı (dosya): '{m.group(1)}' "
                f"bozuldu ve kurtarıldı. Bazı veriler kaybolmuş olabilir."
            ),
            "es": lambda m: (
                f"{{Subárbol del Registro recuperado}} Archivo del registro: '{m.group(1)}' estaba dañado "
                f"y se recuperó. Es posible que se hayan perdido algunos datos."
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"\{Subárbol\s+del\s+Registro\s+recuperado\}\s*Archivo\s+del\s+registro:\s*'([^']+)'\s+"
            r"estaba\s+dañado\s+y\s+se\s+recuperó\.\s*Es\s+posible\s+que\s+se\s+hayan\s+perdido\s+algunos\s+datos\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"{{Kayıt Defteri Kovanı Kurtarıldı}} Kayıt defteri kovanı (dosya): '{m.group(1)}' "
                f"bozuldu ve kurtarıldı. Bazı veriler kaybolmuş olabilir."
            ),
            "en": lambda m: (
                f"{{Registry Hive Recovered}} Registry hive (file): '{m.group(1)}' was corrupted "
                f"and has been recovered. Some data may have been lost."
            ),
        },
    ),
    # WMI 63
    (
        "tr",
        re.compile(
            r"LocalSystem\s+hesabını\s+kullanmak\s+için\s+(\S+)\s+Windows\s+Yönetim\s+Araçları\s+ad\s+alanında\s+"
            r"(\S+)\s+sağlayıcısı\s+kaydettirildi\.\s*Bu\s+hesap\s+yetkilendirildi\s+ve\s+sağlayıcı\s+kullanıcı\s+"
            r"isteklerinin\s+özelliklerini\s+doğru\s+almazsa\s+güvenlik\s+ihlaline\s+neden\s+olabilir\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"Provider {m.group(2)} is registered in WMI namespace {m.group(1)} to use the LocalSystem account. "
                f"This account is privileged and may pose a security risk if user requests are not handled safely."
            ),
            "es": lambda m: (
                f"El proveedor {m.group(2)} está registrado en el espacio de nombres WMI {m.group(1)} con la cuenta "
                f"LocalSystem. Esta cuenta tiene privilegios y puede suponer un riesgo de seguridad."
            ),
        },
    ),
    (
        "en",
        re.compile(
            r"Provider\s+(\S+)\s+is\s+registered\s+in\s+WMI\s+namespace\s+(\S+)\s+to\s+use\s+the\s+LocalSystem\s+account\.\s*"
            r"This\s+account\s+is\s+privileged\s+and\s+may\s+pose\s+a\s+security\s+risk\s+if\s+user\s+requests\s+are\s+not\s+handled\s+safely\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"LocalSystem hesabını kullanmak için {m.group(2)} Windows Yönetim Araçları ad alanında "
                f"{m.group(1)} sağlayıcısı kaydettirildi. Bu hesap yetkilidir ve istekler güvenli işlenmezse güvenlik riski oluşturabilir."
            ),
            "es": lambda m: (
                f"El proveedor {m.group(1)} está registrado en el espacio de nombres WMI {m.group(2)} con la cuenta "
                f"LocalSystem. Esta cuenta tiene privilegios y puede suponer un riesgo de seguridad."
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+proveedor\s+(\S+)\s+está\s+registrado\s+en\s+el\s+espacio\s+de\s+nombres\s+WMI\s+(\S+)\s+con\s+la\s+cuenta\s+"
            r"LocalSystem\.\s*Esta\s+cuenta\s+tiene\s+privilegios\s+y\s+puede\s+suponer\s+un\s+riesgo\s+de\s+seguridad\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"LocalSystem hesabını kullanmak için {m.group(2)} Windows Yönetim Araçları ad alanında "
                f"{m.group(1)} sağlayıcısı kaydettirildi. Bu hesap yetkilidir ve istekler güvenli işlenmezse güvenlik riski oluşturabilir."
            ),
            "en": lambda m: (
                f"Provider {m.group(1)} is registered in WMI namespace {m.group(2)} to use the LocalSystem account. "
                f"This account is privileged and may pose a security risk if user requests are not handled safely."
            ),
        },
    ),
    # VSS 8193
    (
        "tr",
        re.compile(
            r"Birim\s+Gölge\s+Kopyası\s+Hizmeti\s+hatası:\s*(\S+)\s+yordamı\s+çağrılırken\s+beklenmeyen\s+hata\.",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Volume Shadow Copy Service error: Unexpected error calling routine {m.group(1)}.",
            "es": lambda m: f"Error del Servicio de instantáneas de volumen: error inesperado al llamar a la rutina {m.group(1)}.",
        },
    ),
    (
        "en",
        re.compile(
            r"Volume\s+Shadow\s+Copy\s+Service\s+error:\s*Unexpected\s+error\s+calling\s+routine\s+(\S+)\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Birim Gölge Kopyası Hizmeti hatası: {m.group(1)} yordamı çağrılırken beklenmeyen hata.",
            "es": lambda m: f"Error del Servicio de instantáneas de volumen: error inesperado al llamar a la rutina {m.group(1)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"Error\s+del\s+Servicio\s+de\s+instantáneas\s+de\s+volumen:\s*error\s+inesperado\s+al\s+llamar\s+a\s+la\s+rutina\s+(\S+)\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Birim Gölge Kopyası Hizmeti hatası: {m.group(1)} yordamı çağrılırken beklenmeyen hata.",
            "en": lambda m: f"Volume Shadow Copy Service error: Unexpected error calling routine {m.group(1)}.",
        },
    ),
    # VSS 13
    (
        "tr",
        re.compile(
            r"Birim\s+Gölge\s+Kopyası\s+Hizmeti\s+bilgileri:\s*CLSID'si\s+(\{[0-9A-Fa-f-]+\})\s+olan\s+(\S+)\s+adlı\s+COM\s+Sunucusu\s+başlatılamadı\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Volume Shadow Copy Service information: COM Server with CLSID {m.group(1)} ({m.group(2)}) could not be started.",
            "es": lambda m: f"Información del Servicio de instantáneas de volumen: no se pudo iniciar el servidor COM con CLSID {m.group(1)} ({m.group(2)}).",
        },
    ),
    (
        "en",
        re.compile(
            r"Volume\s+Shadow\s+Copy\s+Service\s+information:\s*(?:The\s+)?COM\s+Server\s+with\s+CLSID\s+(\{[0-9A-Fa-f-]+\})\s*"
            r"(?:and\s+name\s+(\S+)\s+cannot|\((\S+)\)\s+could\s+not)\s+be\s+started\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Birim Gölge Kopyası Hizmeti bilgileri: CLSID'si {m.group(1)} olan {m.group(2) or m.group(3)} adlı COM Sunucusu başlatılamadı.",
            "es": lambda m: f"Información del Servicio de instantáneas de volumen: no se pudo iniciar el servidor COM con CLSID {m.group(1)} ({m.group(2) or m.group(3)}).",
        },
    ),
    (
        "es",
        re.compile(
            r"Información\s+del\s+Servicio\s+de\s+instantáneas\s+de\s+volumen:\s*no\s+se\s+pudo\s+iniciar\s+el\s+servidor\s+COM\s+"
            r"con\s+CLSID\s+(\{[0-9A-Fa-f-]+\})\s+\(([^)]+)\)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Birim Gölge Kopyası Hizmeti bilgileri: CLSID'si {m.group(1)} olan {m.group(2)} adlı COM Sunucusu başlatılamadı.",
            "en": lambda m: f"Volume Shadow Copy Service information: COM Server with CLSID {m.group(1)} ({m.group(2)}) could not be started.",
        },
    ),
    # Winlogon 6004
    (
        "tr",
        re.compile(
            r"Winlogon\s+bildirim\s+abonesi\s+<([^>]+)>,\s+kritik\s+bir\s+bildirim\s+olayını\s+gerçekleştiremedi\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The Winlogon notification subscriber <{m.group(1)}> failed a critical notification event.",
            "es": lambda m: f"El suscriptor de notificaciones de Winlogon <{m.group(1)}> falló en un evento crítico.",
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+[Ww]inlogon\s+notification\s+subscriber\s+<([^>]+)>\s+failed\s+a\s+critical\s+notification\s+event\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Winlogon bildirim abonesi <{m.group(1)}>, kritik bir bildirim olayını gerçekleştiremedi.",
            "es": lambda m: f"El suscriptor de notificaciones de Winlogon <{m.group(1)}> falló en un evento crítico.",
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+suscriptor\s+de\s+notificaciones\s+de\s+Winlogon\s+<([^>]+)>\s+falló\s+en\s+un\s+evento\s+crítico\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"Winlogon bildirim abonesi <{m.group(1)}>, kritik bir bildirim olayını gerçekleştiremedi.",
            "en": lambda m: f"The Winlogon notification subscriber <{m.group(1)}> failed a critical notification event.",
        },
    ),
    # NDIS 10400 (mixed TR + EN reason)
    (
        "tr",
        re.compile(
            r'Ağ\s+arabirimi\s+"([^"]+)",\s+sıfırlanmaya\s+başladı\.\s*Donanım\s+sıfırlanırken,\s*ağ\s+bağlantısında\s+'
            r'anlık\s+bir\s+kesinti\s+olacak\.\s*Nedeni:\s*(.+?)\s*Bu\s+ağ\s+arabirimi\s+son\s+başlatıldığından\s+beri\s+'
            r'(\d+)\s+kez\s+sıfırlandı\.?',
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": lambda m: (
                f'Network interface "{m.group(1)}" has begun resetting. There will be a brief network interruption. '
                f'Reason: {m.group(2).strip()} Reset count since last initialization: {m.group(3)}.'
            ),
            "es": lambda m: (
                f'La interfaz de red "{m.group(1)}" comenzó a restablecerse. Habrá una breve interrupción de red. '
                f'Motivo: {m.group(2).strip()} Veces restablecida desde el último inicio: {m.group(3)}.'
            ),
        },
    ),
    (
        "en",
        re.compile(
            r'Network\s+interface\s+"([^"]+)"\s+has\s+begun\s+resetting\.\s*There\s+will\s+be\s+a\s+brief\s+network\s+'
            r'interruption\.\s*Reason:\s*(.+?)\s*Reset\s+count\s+since\s+last\s+initialization:\s*(\d+)\.?',
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": lambda m: (
                f'Ağ arabirimi "{m.group(1)}", sıfırlanmaya başladı. Donanım sıfırlanırken, ağ bağlantısında '
                f'anlık bir kesinti olacak. Nedeni: {m.group(2).strip()} Son başlatmadan beri {m.group(3)} kez sıfırlandı.'
            ),
            "es": lambda m: (
                f'La interfaz de red "{m.group(1)}" comenzó a restablecerse. Habrá una breve interrupción de red. '
                f'Motivo: {m.group(2).strip()} Veces restablecida desde el último inicio: {m.group(3)}.'
            ),
        },
    ),
    (
        "es",
        re.compile(
            r'La\s+interfaz\s+de\s+red\s+"([^"]+)"\s+comenzó\s+a\s+restablecerse\.\s*Habrá\s+una\s+breve\s+interrupción\s+de\s+red\.\s*'
            r'Motivo:\s*(.+?)\s*Veces\s+restablecida\s+desde\s+el\s+último\s+inicio:\s*(\d+)\.?',
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": lambda m: (
                f'Ağ arabirimi "{m.group(1)}", sıfırlanmaya başladı. Donanım sıfırlanırken, ağ bağlantısında '
                f'anlık bir kesinti olacak. Nedeni: {m.group(2).strip()} Son başlatmadan beri {m.group(3)} kez sıfırlandı.'
            ),
            "en": lambda m: (
                f'Network interface "{m.group(1)}" has begun resetting. There will be a brief network interruption. '
                f'Reason: {m.group(2).strip()} Reset count since last initialization: {m.group(3)}.'
            ),
        },
    ),
    # Application Error 1005 (opening sentence)
    (
        "tr",
        re.compile(
            r"Windows\s+aşağıdakilerden\s+biri\s+nedeniyle\s+(\S+)\s+dosyasına\s+erişemiyor:.*?"
            r"Windows\s+bu\s+hata\s+(?:yüzünden|nedeniyle)\s+(.+?)\s+(?:programını|uygulamasını)\s+kapattı\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": _fmt_1005("en"),
            "es": _fmt_1005("es"),
        },
    ),
    (
        "en",
        re.compile(
            r"Windows\s+cannot\s+access\s+the\s+file\s+(\S+)\s+for\s+one\s+of\s+the\s+following\s+reasons:.*?"
            r"Windows\s+closed\s+the\s+program\s+(.+?)\s+because\s+of\s+this\s+error\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": _fmt_1005("tr"),
            "es": _fmt_1005("es"),
        },
    ),
    (
        "es",
        re.compile(
            r"Windows\s+no\s+puede\s+acceder\s+al\s+archivo\s+(\S+)\s+por\s+una\s+de\s+estas\s+razones:.*?"
            r"Windows\s+cerró\s+la\s+aplicación\s+(.+?)\s+debido\s+a\s+este\s+error\.?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": _fmt_1005("tr"),
            "en": _fmt_1005("en"),
        },
    ),
    # nvlddmkm 153 / missing event description
    (
        "en",
        re.compile(
            r"The\s+description\s+for\s+Event\s+ID\s+(\d+)\s+from\s+source\s+(\S+)\s+cannot\s+be\s+found\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} kaynağından {m.group(1)} Olay Kimliği için açıklama bulunamıyor.",
            "es": lambda m: f"No se encontró la descripción del evento {m.group(1)} del origen {m.group(2)}.",
        },
    ),
    (
        "tr",
        re.compile(
            r"(\S+)\s+kaynağından\s+(\d+)\s+Olay\s+Kimliği\s+için\s+açıklama\s+bulunamıyor\.",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"The description for Event ID {m.group(2)} from source {m.group(1)} cannot be found.",
            "es": lambda m: f"No se encontró la descripción del evento {m.group(2)} del origen {m.group(1)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"No\s+se\s+encontró\s+la\s+descripción\s+del\s+evento\s+(\d+)\s+del\s+origen\s+(\S+)\.",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"{m.group(2)} kaynağından {m.group(1)} Olay Kimliği için açıklama bulunamıyor.",
            "en": lambda m: f"The description for Event ID {m.group(1)} from source {m.group(2)} cannot be found.",
        },
    ),
    # disk 153 (I/O retry)
    (
        "en",
        re.compile(
            r"The\s+IO\s+operation\s+at\s+logical\s+block\s+address\s+(\S+)\s+for\s+Disk\s+(\d+)\s*"
            r"\(PDO\s+name:\s*([^)]+)\)\s+was\s+retried\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"Disk {m.group(2)} (PDO adı: {m.group(3)}) için {m.group(1)} mantıksal blok adresindeki "
                f"G/Ç işlemi yeniden denendi."
            ),
            "es": lambda m: (
                f"Se reintentó la operación de E/S en la dirección lógica {m.group(1)} para el disco {m.group(2)} "
                f"(PDO: {m.group(3)})."
            ),
        },
    ),
    (
        "tr",
        re.compile(
            r"Disk\s+(\d+)\s*\(PDO\s+adı:\s*([^)]+)\)\s+için\s+(\S+)\s+mantıksal\s+blok\s+adresindeki\s+"
            r"G/Ç\s+işlemi\s+yeniden\s+denendi\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: (
                f"The IO operation at logical block address {m.group(3)} for Disk {m.group(1)} "
                f"(PDO name: {m.group(2)}) was retried."
            ),
            "es": lambda m: (
                f"Se reintentó la operación de E/S en la dirección lógica {m.group(3)} para el disco {m.group(1)} "
                f"(PDO: {m.group(2)})."
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"Se\s+reintentó\s+la\s+operación\s+de\s+E/S\s+en\s+la\s+dirección\s+lógica\s+(\S+)\s+"
            r"para\s+el\s+disco\s+(\d+)\s*\(PDO:\s*([^)]+)\)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: (
                f"Disk {m.group(2)} (PDO adı: {m.group(3)}) için {m.group(1)} mantıksal blok adresindeki "
                f"G/Ç işlemi yeniden denendi."
            ),
            "en": lambda m: (
                f"The IO operation at logical block address {m.group(1)} for Disk {m.group(2)} "
                f"(PDO name: {m.group(3)}) was retried."
            ),
        },
    ),
    # DeviceSetupManager 131
    (
        "en",
        re.compile(
            r"Metadata\s+staging\s+failed,\s*result=(0x[0-9a-fA-F]+)\s+for\s+container\s+'([^']+)'\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"'{m.group(2)}' kapsayıcısı için meta veri hazırlama başarısız oldu (sonuç={m.group(1)}).",
            "es": lambda m: f"Error al preparar los metadatos del contenedor '{m.group(2)}' (resultado={m.group(1)}).",
        },
    ),
    (
        "tr",
        re.compile(
            r"'([^']+)'\s+kapsayıcısı\s+için\s+meta\s+veri\s+hazırlama\s+başarısız\s+oldu\s*\(sonuç=(0x[0-9a-fA-F]+)\)\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Metadata staging failed, result={m.group(2)} for container '{m.group(1)}'.",
            "es": lambda m: f"Error al preparar los metadatos del contenedor '{m.group(1)}' (resultado={m.group(2)}).",
        },
    ),
    (
        "es",
        re.compile(
            r"Error\s+al\s+preparar\s+los\s+metadatos\s+del\s+contenedor\s+'([^']+)'\s*\(resultado=(0x[0-9a-fA-F]+)\)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"'{m.group(1)}' kapsayıcısı için meta veri hazırlama başarısız oldu (sonuç={m.group(2)}).",
            "en": lambda m: f"Metadata staging failed, result={m.group(2)} for container '{m.group(1)}'.",
        },
    ),
    # Kernel-EventTracing 2
    (
        "en",
        re.compile(
            r"Session\s+'([^']+)'\s+failed\s+to\s+start\s+with\s+the\s+following\s+error:\s*(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"'{m.group(1)}' oturumu şu hata ile başlatılamadı: {m.group(2)}.",
            "es": lambda m: f"La sesión '{m.group(1)}' no pudo iniciarse con el siguiente error: {m.group(2)}.",
        },
    ),
    (
        "tr",
        re.compile(
            r"'([^']+)'\s+oturumu\s+şu\s+hata\s+ile\s+başlatılamadı:\s*(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda m: f"Session '{m.group(1)}' failed to start with the following error: {m.group(2)}.",
            "es": lambda m: f"La sesión '{m.group(1)}' no pudo iniciarse con el siguiente error: {m.group(2)}.",
        },
    ),
    (
        "es",
        re.compile(
            r"La\s+sesión\s+'([^']+)'\s+no\s+pudo\s+iniciarse\s+con\s+el\s+siguiente\s+error:\s*(0x[0-9a-fA-F]+)\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda m: f"'{m.group(1)}' oturumu şu hata ile başlatılamadı: {m.group(2)}.",
            "en": lambda m: f"Session '{m.group(1)}' failed to start with the following error: {m.group(2)}.",
        },
    ),
    # BTHUSB 31 (LE hardware filtering buffer notice)
    (
        "tr",
        re.compile(
            r"Yerel\s+bağdaştırıcı\s+Bluetooth\s+Düşük\s+Enerji\s+reklamlarının\s+donanım\s+filtresini\s+"
            r"desteklemek\s+için\s+gereken\s+arabellek\s+alt\s+sınırını\s+desteklemiyor\."
            r"(?:\s*Bu\s+durumda\s+sisteminiz,.*?tüketebilir\.?)?",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": lambda _m: (
                "The local Bluetooth adapter lacks the minimum buffer count needed for hardware filtering "
                "of Low Energy advertisements, which may increase power usage."
            ),
            "es": lambda _m: (
                "El adaptador Bluetooth local no dispone del mínimo de búferes necesarios para filtrar por hardware "
                "anuncios de baja energía, lo que puede aumentar el consumo energético."
            ),
        },
    ),
    (
        "en",
        re.compile(
            r"The\s+local\s+Bluetooth\s+adapter\s+lacks\s+the\s+minimum\s+buffer\s+count\s+needed\s+for\s+"
            r"hardware\s+filtering\s+of\s+Low\s+Energy\s+advertisements,\s+which\s+may\s+increase\s+power\s+usage\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda _m: (
                "Yerel bağdaştırıcı, Bluetooth Düşük Enerji reklamlarının donanım filtresi için gereken "
                "minimum arabellek sayısını desteklemiyor; bu durum güç tüketimini artırabilir."
            ),
            "es": lambda _m: (
                "El adaptador Bluetooth local no dispone del mínimo de búferes necesarios para filtrar por hardware "
                "anuncios de baja energía, lo que puede aumentar el consumo energético."
            ),
        },
    ),
    (
        "es",
        re.compile(
            r"El\s+adaptador\s+Bluetooth\s+local\s+no\s+dispone\s+del\s+mínimo\s+de\s+búferes\s+necesarios\s+"
            r"para\s+filtrar\s+por\s+hardware\s+anuncios\s+de\s+baja\s+energía,\s+lo\s+que\s+puede\s+aumentar\s+el\s+consumo\s+energético\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda _m: (
                "Yerel bağdaştırıcı, Bluetooth Düşük Enerji reklamlarının donanım filtresi için gereken "
                "minimum arabellek sayısını desteklemiyor; bu durum güç tüketimini artırabilir."
            ),
            "en": lambda _m: (
                "The local Bluetooth adapter lacks the minimum buffer count needed for hardware filtering "
                "of Low Energy advertisements, which may increase power usage."
            ),
        },
    ),
    # Tcpip 4227 (port exhaustion / TIME_WAIT reuse)
    (
        "tr",
        re.compile(
            r"Seçili\s+yerel\s+bitiş\s+noktası\s+aynı\s+uzak\s+bitiş\s+noktasına\s+bağlanmak\s+için\s+"
            r"yakın\s+bir\s+zamanda\s+kullanıldığından,\s*TCP/IP\s+giden\s+bir\s+bağlantı\s+kuramadı\..*",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": lambda _m: (
                "TCP/IP failed to establish an outgoing connection because the selected local endpoint was "
                "recently used to connect to the same remote endpoint (ephemeral port reuse cooldown)."
            ),
            "es": lambda _m: (
                "TCP/IP no pudo establecer una conexión saliente porque el puerto local seleccionado se usó "
                "recientemente con el mismo destino remoto (espera de reutilización de puertos)."
            ),
        },
    ),
    (
        "en",
        re.compile(
            r"TCP/IP\s+failed\s+to\s+establish\s+an\s+outgoing\s+connection\s+because\s+the\s+selected\s+local\s+"
            r"endpoint\s+was\s+recently\s+used\s+to\s+connect\s+to\s+the\s+same\s+remote\s+endpoint.*",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "tr": lambda _m: (
                "TCP/IP, seçili yerel bitiş noktası aynı uzak hedef için yakın zamanda kullanıldığından "
                "giden bağlantı kuramadı (bağlantı noktası yeniden kullanım bekleme süresi)."
            ),
            "es": lambda _m: (
                "TCP/IP no pudo establecer una conexión saliente porque el puerto local seleccionado se usó "
                "recientemente con el mismo destino remoto (espera de reutilización de puertos)."
            ),
        },
    ),
    # Application Error 1005 trailing advice section (Kullanıcı Eylemi ... Ek Veriler)
    (
        "tr",
        re.compile(
            r"Kullanıcı\s+Eylemi\s*\n.*?(?=\n\s*Ek\s+Veriler|\Z)",
            re.IGNORECASE | re.DOTALL,
        ),
        {
            "en": lambda _m: (
                "Suggested Action:\n"
                "1. Retry opening the file (the issue may be temporary).\n"
                "2. Verify network connectivity or removable media insertion if applicable.\n"
                "3. Run CHKDSK /F from an elevated Command Prompt to check the file system.\n"
                "4. Restore the file from backup or check if other files on the same disk fail to open."
            ),
            "es": lambda _m: (
                "Acción recomendada:\n"
                "1. Vuelva a abrir el archivo (puede ser un problema temporal).\n"
                "2. Compruebe la red o la conexión del medio extraíble si corresponde.\n"
                "3. Ejecute CHKDSK /F desde un símbolo del sistema con privilegios elevados.\n"
                "4. Restaure el archivo desde una copia de seguridad o compruebe el estado del disco."
            ),
        },
    ),
    # Application Error 1000 labels that may omit colons or prefixes
    (
        "tr",
        re.compile(r"(?m)^Hata\s+uzaklığı:?\s+"),
        {
            "en": lambda _m: "Fault offset: ",
            "es": lambda _m: "Desplazamiento de errores: ",
        },
    ),
    (
        "tr",
        re.compile(r"(?m)^(?:Hatalı\s+u|U)ygulama\s+başlangıç\s+zamanı:\s*"),
        {
            "en": lambda _m: "Faulting application start time: ",
            "es": lambda _m: "Hora de inicio de la aplicación con errores: ",
        },
    ),
    # Line-start labels (safe from matching paths/code in stack traces)
    (
        "en",
        re.compile(r"(?m)^Application:\s*"),
        {"tr": lambda _m: "Uygulama: ", "es": lambda _m: "Aplicación: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Uygulama:\s*"),
        {"en": lambda _m: "Application: ", "es": lambda _m: "Aplicación: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Aplicación:\s*"),
        {"tr": lambda _m: "Uygulama: ", "en": lambda _m: "Application: "},
    ),
    (
        "en",
        re.compile(r"(?m)^CoreCLR\s+Version:\s*"),
        {"tr": lambda _m: "CoreCLR Sürümü: ", "es": lambda _m: "Versión de CoreCLR: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^CoreCLR\s+Sürümü:\s*"),
        {"en": lambda _m: "CoreCLR Version: ", "es": lambda _m: "Versión de CoreCLR: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Versión\s+de\s+CoreCLR:\s*"),
        {"tr": lambda _m: "CoreCLR Sürümü: ", "en": lambda _m: "CoreCLR Version: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\.NET\s+Version:\s*"),
        {"tr": lambda _m: ".NET Sürümü: ", "es": lambda _m: "Versión de .NET: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\.NET\s+Sürümü:\s*"),
        {"en": lambda _m: ".NET Version: ", "es": lambda _m: "Versión de .NET: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Versión\s+de\s+\.NET:\s*"),
        {"tr": lambda _m: ".NET Sürümü: ", "en": lambda _m: ".NET Version: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Framework\s+Version:\s*"),
        {"tr": lambda _m: "Framework Sürümü: ", "es": lambda _m: "Versión de Framework: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Framework\s+Sürümü:\s*"),
        {"en": lambda _m: "Framework Version: ", "es": lambda _m: "Versión de Framework: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Versión\s+de\s+Framework:\s*"),
        {"tr": lambda _m: "Framework Sürümü: ", "en": lambda _m: "Framework Version: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Message:\s*"),
        {"tr": lambda _m: "Mesaj: ", "es": lambda _m: "Mensaje: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Mesaj:\s*"),
        {"en": lambda _m: "Message: ", "es": lambda _m: "Mensaje: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Mensaje:\s*"),
        {"tr": lambda _m: "Mesaj: ", "en": lambda _m: "Message: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Exception\s+Info:\s*"),
        {"tr": lambda _m: "Özel Durum Bilgisi: ", "es": lambda _m: "Información de la excepción: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Özel\s+Durum\s+Bilgisi:\s*"),
        {"en": lambda _m: "Exception Info: ", "es": lambda _m: "Información de la excepción: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Información\s+de\s+la\s+excepción:\s*"),
        {"tr": lambda _m: "Özel Durum Bilgisi: ", "en": lambda _m: "Exception Info: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Stack:\s*$"),
        {"tr": lambda _m: "Yığın İzlemesi (Stack):", "es": lambda _m: "Pila (Stack):"},
    ),
    (
        "tr",
        re.compile(r"(?m)^Yığın\s+İzlemesi\s+\(Stack\):\s*$"),
        {"en": lambda _m: "Stack:", "es": lambda _m: "Pila (Stack):"},
    ),
    (
        "es",
        re.compile(r"(?m)^Pila\s+\(Stack\):\s*$"),
        {"tr": lambda _m: "Yığın İzlemesi (Stack):", "en": lambda _m: "Stack:"},
    ),
    # Security-SPP 8233 line-start labels
    (
        "tr",
        re.compile(r"(?m)^Neden:\s*"),
        {"en": lambda _m: "Reason: ", "es": lambda _m: "Motivo: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Reason:\s*"),
        {"tr": lambda _m: "Neden: ", "es": lambda _m: "Motivo: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Motivo:\s*"),
        {"tr": lambda _m: "Neden: ", "en": lambda _m: "Reason: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Tetikleyici\s*="),
        {"en": lambda _m: "Trigger=", "es": lambda _m: "Desencadenador="},
    ),
    (
        "en",
        re.compile(r"(?m)^Trigger\s*="),
        {"tr": lambda _m: "Tetikleyici=", "es": lambda _m: "Desencadenador="},
    ),
    (
        "es",
        re.compile(r"(?m)^Desencadenador\s*="),
        {"tr": lambda _m: "Tetikleyici=", "en": lambda _m: "Trigger="},
    ),
    # Application Error 1005 labels
    (
        "tr",
        re.compile(r"(?m)^Dosya:\s*"),
        {"en": lambda _m: "File: ", "es": lambda _m: "Archivo: "},
    ),
    (
        "en",
        re.compile(r"(?m)^File:\s*"),
        {"tr": lambda _m: "Dosya: ", "es": lambda _m: "Archivo: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Archivo:\s*"),
        {"tr": lambda _m: "Dosya: ", "en": lambda _m: "File: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Program:\s*"),
        {"en": lambda _m: "Program: ", "es": lambda _m: "Programa: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Programa:\s*"),
        {"tr": lambda _m: "Program: ", "en": lambda _m: "Program: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Ek\s+Veriler\s*$"),
        {"en": lambda _m: "Additional Data", "es": lambda _m: "Datos adicionales"},
    ),
    (
        "en",
        re.compile(r"(?m)^Additional\s+Data\s*$"),
        {"tr": lambda _m: "Ek Veriler", "es": lambda _m: "Datos adicionales"},
    ),
    (
        "es",
        re.compile(r"(?m)^Datos\s+adicionales\s*$"),
        {"tr": lambda _m: "Ek Veriler", "en": lambda _m: "Additional Data"},
    ),
    (
        "tr",
        re.compile(r"(?m)^Hata\s+değeri:\s*"),
        {"en": lambda _m: "Error value: ", "es": lambda _m: "Valor del error: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Error\s+value:\s*"),
        {"tr": lambda _m: "Hata değeri: ", "es": lambda _m: "Valor del error: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Valor\s+del\s+error:\s*"),
        {"tr": lambda _m: "Hata değeri: ", "en": lambda _m: "Error value: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^Disk\s+türü:\s*"),
        {"en": lambda _m: "Disk type: ", "es": lambda _m: "Tipo de disco: "},
    ),
    (
        "en",
        re.compile(r"(?m)^Disk\s+type:\s*"),
        {"tr": lambda _m: "Disk türü: ", "es": lambda _m: "Tipo de disco: "},
    ),
    (
        "es",
        re.compile(r"(?m)^Tipo\s+de\s+disco:\s*"),
        {"tr": lambda _m: "Disk türü: ", "en": lambda _m: "Disk type: "},
    ),
    # Inline Driver: label in WER/BugCheck demo text (only preceded by space or start)
    (
        "en",
        re.compile(r"(?:(?<=^)|(?<=\.\s)|(?<=\s))Driver:\s*"),
        {"tr": lambda _m: "Sürücü: ", "es": lambda _m: "Controlador: "},
    ),
    (
        "tr",
        re.compile(r"(?:(?<=^)|(?<=\.\s)|(?<=\s))Sürücü:\s*"),
        {"en": lambda _m: "Driver: ", "es": lambda _m: "Controlador: "},
    ),
    (
        "es",
        re.compile(r"(?:(?<=^)|(?<=\.\s)|(?<=\s))Controlador:\s*"),
        {"tr": lambda _m: "Sürücü: ", "en": lambda _m: "Driver: "},
    ),
    # Application Hang 1002 indented labels
    (
        "tr",
        re.compile(r"(?m)^\s*İşlem\s+Kimlik\s+No:\s*"),
        {"en": lambda _m: " Process ID: ", "es": lambda _m: " Id. de proceso: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\s*Process\s+ID:\s*"),
        {"tr": lambda _m: " İşlem Kimlik No: ", "es": lambda _m: " Id. de proceso: "},
    ),
    (
        "es",
        re.compile(r"(?m)^\s*Id\.\s+de\s+proceso:\s*"),
        {"tr": lambda _m: " İşlem Kimlik No: ", "en": lambda _m: " Process ID: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Başlatma\s+Saati:\s*"),
        {"en": lambda _m: " Start Time: ", "es": lambda _m: " Hora de inicio: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\s*Start\s+Time:\s*"),
        {"tr": lambda _m: " Başlatma Saati: ", "es": lambda _m: " Hora de inicio: "},
    ),
    (
        "es",
        re.compile(r"(?m)^\s*Hora\s+de\s+inicio:\s*"),
        {"tr": lambda _m: " Başlatma Saati: ", "en": lambda _m: " Start Time: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Sona\s+Erme\s+Saati:\s*"),
        {"en": lambda _m: " Termination Time: ", "es": lambda _m: " Hora de finalización: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\s*Termination\s+Time:\s*"),
        {"tr": lambda _m: " Sona Erme Saati: ", "es": lambda _m: " Hora de finalización: "},
    ),
    (
        "es",
        re.compile(r"(?m)^\s*Hora\s+de\s+finalización:\s*"),
        {"tr": lambda _m: " Sona Erme Saati: ", "en": lambda _m: " Termination Time: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Uygulama\s+Yolu:\s*"),
        {"en": lambda _m: " Application Path: ", "es": lambda _m: " Ruta de acceso de la aplicación: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\s*Application\s+Path:\s*"),
        {"tr": lambda _m: " Uygulama Yolu: ", "es": lambda _m: " Ruta de acceso de la aplicación: "},
    ),
    (
        "es",
        re.compile(r"(?m)^\s*Ruta\s+de\s+acceso\s+de\s+la\s+aplicación:\s*"),
        {"tr": lambda _m: " Uygulama Yolu: ", "en": lambda _m: " Application Path: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Askı\s+türü:\s*"),
        {"en": lambda _m: " Hang type: ", "es": lambda _m: " Tipo de bloqueo: "},
    ),
    (
        "en",
        re.compile(r"(?m)^\s*Hang\s+type:\s*"),
        {"tr": lambda _m: " Askı türü: ", "es": lambda _m: " Tipo de bloqueo: "},
    ),
    (
        "es",
        re.compile(r"(?m)^\s*Tipo\s+de\s+bloqueo:\s*"),
        {"tr": lambda _m: " Askı türü: ", "en": lambda _m: " Hang type: "},
    ),
    # Application Hang 1002 unknown hang type value
    (
        "en",
        re.compile(r"(?i)(Askı\s+türü:\s*)Unknown\b"),
        {"tr": lambda m: f"{m.group(1)}Bilinmiyor"},
    ),
    (
        "en",
        re.compile(r"(?i)(Tipo\s+de\s+bloqueo:\s*)Unknown\b"),
        {"es": lambda m: f"{m.group(1)}Desconocido"},
    ),
    (
        "tr",
        re.compile(r"(?i)(Hang\s+type:\s*)Bilinmiyor\b"),
        {"en": lambda m: f"{m.group(1)}Unknown"},
    ),
    (
        "es",
        re.compile(r"(?i)(Hang\s+type:\s*)Desconocido\b"),
        {"en": lambda m: f"{m.group(1)}Unknown"},
    ),
    # Application Error 1000 / 1002 trailing leading-space labels
    (
        "tr",
        re.compile(r"(?m)^\s*Rapor\s+[Kk]imliği:\s*"),
        {"en": lambda _m: "Report Id: ", "es": lambda _m: "Id. de informe: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Hatalı\s+paket\s+tam\s+adı:\s*"),
        {"en": lambda _m: "Faulting package full name: ", "es": lambda _m: "Nombre completo del paquete con errores: "},
    ),
    (
        "tr",
        re.compile(r"(?m)^\s*Hatalı\s+paketle\s+ilgili\s+uygulama\s+kimliği:\s*"),
        {
            "en": lambda _m: "Faulting package-relative application ID: ",
            "es": lambda _m: "Id. de aplicación relativa al paquete con errores: ",
        },
    ),
    # DCOM 10016 tail notice
    (
        "tr",
        re.compile(
            r"Bu\s+güvenlik\s+izni,\s*Bileşen\s+Hizmetleri\s+yönetim\s+aracı\s+kullanılarak\s+değiştirilebilir\.?",
            re.IGNORECASE,
        ),
        {
            "en": lambda _m: "This permission can be modified in Component Services.",
            "es": lambda _m: "Este permiso puede modificarse en Servicios de componentes.",
        },
    ),
    (
        "en",
        re.compile(
            r"This\s+security\s+permission\s+can\s+be\s+modified\s+using\s+the\s+Component\s+Services\s+administrative\s+tool\.?",
            re.IGNORECASE,
        ),
        {
            "tr": lambda _m: "Bu güvenlik izni Bileşen Hizmetleri üzerinden değiştirilebilir.",
            "es": lambda _m: "Este permiso puede modificarse en Servicios de componentes.",
        },
    ),
)


# ---------------------------------------------------------------------------
# Phrase triples: (tr, en, es) — ordered carefully so longer matches win
# ---------------------------------------------------------------------------

_PHRASE_TRIPLES: tuple[tuple[str, str, str], ...] = (
    # Kernel-Power 41 (real Turkish uses 'başlatılmış' OR 'başlatıldı')
    (
        "Sistem düzgün kapatılmadan yeniden başlatılmış. Bu hatanın nedeni sistemin yanıt vermeyi durdurması, kilitlenmesi veya beklenmeyen bir şekilde güç kaybına uğramış olması olabilir.",
        "The system rebooted without a clean shutdown. This may happen if the system stopped responding, crashed, or lost power unexpectedly.",
        "El sistema se reinició sin apagarse correctamente. Puede deberse a un bloqueo, fallo crítico o pérdida inesperada de energía.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatıldı. Bu hatanın nedeni sistemin yanıt vermeyi durdurması, kilitlenmesi veya beklenmeyen bir şekilde güç kaybına uğramış olması olabilir.",
        "The system rebooted without a clean shutdown. This may happen if the system stopped responding, crashed, or lost power unexpectedly.",
        "El sistema se reinició sin apagarse correctamente. Puede deberse a un bloqueo, fallo crítico o pérdida inesperada de energía.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatılmış.",
        "The system rebooted without a clean shutdown.",
        "El sistema se reinició sin apagarse correctamente.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatıldı.",
        "The system rebooted without a clean shutdown.",
        "El sistema se reinició sin apagarse correctamente.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatıldı.",
        "The system has rebooted without cleanly shutting down first.",
        "El sistema se reinició sin apagarse limpiamente primero.",
    ),
    # Application Hang 1002 follow-up
    (
        "Sorun hakkında daha fazla bilgi olup olmadığını görmek için Güvenlik ve Bakım denetim masasında sorunun geçmişine göz atın.",
        "Check problem history in Security and Maintenance for additional details.",
        "Consulte el historial de problemas en Seguridad y mantenimiento para más detalles.",
    ),
    # BugCheck 1001 tails
    ("Döküm şuraya kaydedildi:", "A dump was saved in:", "Se guardó un volcado en:"),
    ("Şuraya bir döküm kaydedildi:", "A dump was saved in:", "Se guardó un volcado en:"),
    ("Rapor Kimliği:", "Report Id:", "Id. de informe:"),
    ("Rapor kimliği:", "Report Id:", "Id. de informe:"),
    # Application Error 1000 labels
    ("Hatalı uygulama adı:", "Faulting application name:", "Nombre de la aplicación con errores:"),
    ("Hatalı modül adı:", "Faulting module name:", "Nombre del módulo con errores:"),
    ("Özel durum kodu:", "Exception code:", "Código de excepción:"),
    ("Hatalı işlem kimliği:", "Faulting process id:", "Identificador del proceso con errores:"),
    ("Hatalı uygulama başlangıç zamanı:", "Faulting application start time:", "Hora de inicio de la aplicación con errores:"),
    ("Hatalı uygulama yolu:", "Faulting application path:", "Ruta de acceso de la aplicación con errores:"),
    ("Hatalı modül yolu:", "Faulting module path:", "Ruta de acceso del módulo con errores:"),
    ("Hatalı paket tam adı:", "Faulting package full name:", "Nombre completo del paquete con errores:"),
    ("Hatalı paketle ilgili uygulama kimliği:", "Faulting package-relative application ID:", "Id. de aplicación relativa al paquete con errores:"),
    ("zaman damgası:", "time stamp:", "marca de tiempo:"),
    (", sürüm:", ", version:", ", versión:"),
    # Application Error 1005 line
    (
        "Hata değeri Ek Veriler bölümünde listelendi.",
        "The error value is listed in the Additional Data section.",
        "El valor del error aparece en la sección Datos adicionales.",
    ),
    # .NET Runtime 1025 / 1026
    (
        "Açıklama: Uygulama, System.Environment.FailFast aracılığıyla işlemin sonlandırılmasını istedi.",
        "Description: The application requested process termination through System.Environment.FailFast.",
        "Descripción: La aplicación solicitó la finalización del proceso mediante System.Environment.FailFast.",
    ),
    (
        "Açıklama: İşlem, işlenmeyen bir özel durum nedeniyle sonlandırıldı.",
        "Description: The process was terminated due to an unhandled exception.",
        "Descripción: El proceso finalizó debido a una excepción no controlada.",
    ),
    ("İşlem iptal edildi.", "The operation was canceled.", "Se canceló la operación."),
    # SCM common errors
    (
        "Hizmet, belirli aralıklarla yapılan başlama veya denetim isteğine yanıt vermedi.",
        "The service did not respond to the start or control request in a timely fashion.",
        "El servicio no respondió a tiempo a la solicitud de inicio o control.",
    ),
    (
        "Hizmet belirtilen sürede başlatma veya denetim isteğine yanıt vermedi.",
        "The service did not respond to the start or control request in a timely fashion.",
        "El servicio no respondió a tiempo a la solicitud de inicio o control.",
    ),
    (
        "Hizmetin düzgün yapılandırıldığından emin olmak için, Microsoft Yönetim Konsolu'ndaki (MMC) Hizmetler ek bileşenini kullanın.",
        "Check the Services snap-in in MMC to verify the service configuration.",
        "Revise la consola Servicios (MMC) para verificar la configuración del servicio.",
    ),
    (
        "Hizmet başlatılamıyor. İşleyici geçersiz",
        "Service cannot be started. The handle is invalid",
        "No se puede iniciar el servicio. El identificador no es válido",
    ),
    # Security-SPP 8233 / 1017
    (
        "Kural altyapısı, başarısız bir VL etkinleştirme girişimi bildirdi.",
        "The rules engine reported a failed VL activation attempt.",
        "El motor de reglas informó de un intento fallido de activación VL.",
    ),
    ("Satın Alma Belgesi yüklenemedi.", "Failed to load Proof of Purchase.", "No se pudo cargar el comprobante de compra."),
    ("Kısmi Pkey=", "Partial Pkey=", "Clave parcial="),
    ("Ayrıntılı Hata", "Detailed Error", "Error detallado"),
    # Defrag 264 reason
    (
        "İstenen işlem birimi yedekleyen donanım tarafından desteklenmiyor.",
        "The requested operation is not supported by the hardware backing this volume.",
        "La operación solicitada no es compatible con el hardware de este volumen.",
    ),
    # e1dexpress 27
    ("Ağ bağlantısı kesildi.", "Network link is disconnected.", "El enlace de red está desconectado."),
    # NDIS 10400 reason
    (
        "Ağ sürücüsü sıfırlanmasını istedi.",
        "The network driver requested that it be reset.",
        "El controlador de red solicitó su restablecimiento.",
    ),
    # CoworkVMService 1
    (
        "SCM kurtarma eylemleri yapılandırılamadı; hizmet çökerse makine yeniden başlatılana kadar yeniden başlamaz: hizmet açma:",
        "failed to configure SCM recovery actions; if the service crashes it will not restart until the machine reboots: open service:",
        "no se pudieron configurar las acciones de recuperación de SCM; si el servicio falla, no se reiniciará hasta que se reinicie el equipo: abrir servicio:",
    ),
    # WHEA-Logger 17
    (
        "Düzeltilmiş bir donanım hatası oluştu.",
        "A corrected hardware error has occurred.",
        "Se produjo un error de hardware corregido.",
    ),
    ("Bileşen:", "Component:", "Componente:"),
    ("Hata Kaynağı:", "Error Source:", "Origen del error:"),
    ("Aygıt:", "Device:", "Dispositivo:"),
    # nvlddmkm 153 tail
    ("Hata şu GPUID üzerinde oluştu:", "Error occurred on GPUID:", "El error ocurrió en GPUID:"),
    # volmgr 161 / 162
    (
        "Döküm dosyası oluşturma, döküm oluşturma sırasındaki bir hata nedeniyle başarısız oldu.",
        "Dump file creation failed during dump generation.",
        "Error al crear el archivo de volcado durante la generación del volcado.",
    ),
    ("Döküm dosyası oluşturuldu.", "Dump file generation succeeded.", "El archivo de volcado se creó correctamente."),
    # Disk / NTFS / CPU
    ("Aygıtında bozuk bir blok var.", "The device has a bad block.", "El dispositivo tiene un bloque defectuoso."),
    ("sürücüsü denetleyici hatası algıladı.", "The driver detected a controller error.", "El controlador detectó un error de controladora."),
    ("Dosya sistemi yapısında bozulma algılandı.", "A corruption was discovered in the file system structure.", "Se detectó un daño en la estructura del sistema de archivos."),
    (
        "grubundaki işlemci hızı sistem üretici yazılımı tarafından sınırlandırılıyor.",
        "The speed of processor in group is being limited by system firmware.",
        "La velocidad del procesador está limitada por el firmware del sistema.",
    ),
    # Win32 / HRESULT error suffixes
    (
        "Varolmayan bir jetona başvurma girişimi yapıldı.",
        "An attempt was made to reference a token that does not exist.",
        "Se intentó hacer referencia a un token que no existe.",
    ),
    (
        "Sistem belirtilen dosyayı bulamıyor.",
        "The system cannot find the file specified.",
        "El sistema no puede encontrar el archivo especificado.",
    ),
    ("Bilinen böyle bir ana bilgisayar yok.", "No such host is known.", "Host desconocido."),
    ("Böyle bir arabirim desteklenmiyor", "No such interface supported", "Interfaz no compatible"),
    ("Sistem kapatma işlemi sürüyor.", "A system shutdown is in progress.", "Hay un apagado del sistema en curso."),
    ("İstek desteklenmiyor.", "The request is not supported.", "No se admite la solicitud."),
    ("Erişim engellendi.", "Access is denied.", "Acceso denegado."),
)


def _apply_phrases(text: str, target_lang: str) -> tuple[str, bool]:
    dst_idx = _lang_index(target_lang)
    out = text
    changed = False
    for triple in _PHRASE_TRIPLES:
        dst_phrase = triple[dst_idx]
        for src_idx, src_phrase in enumerate(triple):
            if src_idx == dst_idx or src_phrase == dst_phrase:
                continue
            if src_phrase in out:
                new_out = out.replace(src_phrase, dst_phrase)
                if new_out != out:
                    out = new_out
                    changed = True
    return out, changed


def translate_event_message(text: str, target_lang: str) -> tuple[str, bool]:
    """Translate standard Windows Event Log messages offline between TR, EN, and ES.

    Returns (result_text, was_translated).
    """
    if not text or not text.strip():
        return text or "", False

    clean = _BIDI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n").strip()
    target = target_lang if target_lang in ("en", "tr", "es") else "en"

    out = clean
    changed = False

    # Pass 1: Bidirectional structured regex templates (never return early so mixed-language messages finish translating)
    for src_lang, pat, repls in _TEMPLATE_RULES:
        if src_lang == target:
            continue
        repl = repls.get(target)
        if repl is None:
            continue
        new_out, did_change = _apply_regex(out, pat, repl)
        if did_change:
            out = new_out
            changed = True

    # Pass 2: Phrase & Win32 error suffix table
    new_out, did_change = _apply_phrases(out, target)
    if did_change:
        out = new_out
        changed = True

    return (out, True) if changed else (clean, False)
