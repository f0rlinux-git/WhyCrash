"""100% offline trilingual (TR <-> EN <-> ES) translator for common Windows Event Log messages."""

from __future__ import annotations

import re

_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\ufeff]")

# Event 6008 (unexpected shutdown)
_E6008_TR_RE = re.compile(
    r"^\s*(\d{1,2}:\d{2}:\d{2})\s*,\s*(\d{1,2}\.\d{1,2}\.\d{4})\s+tarihinde\s+gerçekleşen\s+önceki\s+sistem\s+kapanışı\s+beklenmiyordu\.?\s*$",
    re.IGNORECASE,
)
_E6008_EN_RE = re.compile(
    r"^\s*The\s+previous\s+system\s+shutdown\s+at\s+(\d{1,2}:\d{2}:\d{2})\s+on\s+(\d{1,2}[./]\d{1,2}[./]\d{4})\s+was\s+unexpected\.?\s*$",
    re.IGNORECASE,
)
_E6008_ES_RE = re.compile(
    r"^\s*El\s+apagado\s+anterior\s+del\s+sistema\s+a\s+las\s+(\d{1,2}:\d{2}:\d{2})\s+el\s+(\d{1,2}[./]\d{1,2}[./]\d{4})\s+fue\s+inesperado\.?\s*$",
    re.IGNORECASE,
)

# Display 4101 (GPU TDR recovery)
_D4101_TR_RE = re.compile(
    r"^\s*Görüntü\s+sürücüsü\s+(\S+)\s+yanıt\s+vermeyi\s+kesti\s+ve\s+başarıyla\s+bu\s+durumdan\s+kurtuldu\.?\s*$",
    re.IGNORECASE,
)
_D4101_EN_RE = re.compile(
    r"^\s*Display\s+driver\s+(\S+)\s+stopped\s+responding\s+and\s+has\s+successfully\s+recovered\.?\s*$",
    re.IGNORECASE,
)
_D4101_ES_RE = re.compile(
    r"^\s*El\s+controlador\s+de\s+pantalla\s+(\S+)\s+dejó\s+de\s+responder\s+y\s+se\s+recuperó\s+correctamente\.?\s*$",
    re.IGNORECASE,
)

# Application Hang 1002 (covers both Turkish Windows variants)
_H1002_TR_RE = re.compile(
    r"(\S+)\s+programının\s+(\S+)\s+sürümü\s*,?\s*Windows\s+ile\s+(?:birlikte\s+çalışmayı|etkileşimi)\s+durdurdu\s+ve\s+kapatıldı\.?",
    re.IGNORECASE,
)
_H1002_EN_RE = re.compile(
    r"The\s+program\s+(\S+)\s+version\s+(\S+)\s+stopped\s+interacting\s+with\s+Windows\s+and\s+was\s+closed\.?",
    re.IGNORECASE,
)
_H1002_ES_RE = re.compile(
    r"El\s+programa\s+(\S+)\s+versión\s+(\S+)\s+dejó\s+de\s+interactuar\s+con\s+Windows\s+y\s+se\s+cerró\.?",
    re.IGNORECASE,
)

# BugCheck 1001 (covers both Turkish Windows variants)
_BC1001_TR_RE = re.compile(
    r"(?:Bu\s+)?[bB]ilgisayar\s+bir\s+hata\s+denetiminde[n]?\s+yeniden\s+başlatıldı\.\s*(?:Yapılan\s+)?[hH]ata\s+denetimi:\s*([^\r\n]+)",
    re.IGNORECASE,
)
_BC1001_EN_RE = re.compile(
    r"The\s+computer\s+has\s+rebooted\s+from\s+a\s+bugcheck\.\s*The\s+bugcheck\s+was:\s*([^\r\n]+)",
    re.IGNORECASE,
)
_BC1001_ES_RE = re.compile(
    r"El\s+equipo\s+se\s+reinició\s+después\s+de\s+una\s+comprobación\s+de\s+errores\.\s*La\s+comprobación\s+de\s+errores\s+fue:\s*([^\r\n]+)",
    re.IGNORECASE,
)

# Windows Update 20 (Turkish real format)
_WU20_TR_RE = re.compile(
    r"Yükleme\s+Hatası:\s*Windows\s*,\s*şu\s+güncelleştirmeyi\s+(0x[0-9a-fA-F]+)\s+hatası\s+ile\s+yükleyemedi:\s*([^\r\n]+)",
    re.IGNORECASE,
)

# DNS Client 1014 (Turkish real format)
_DNS1014_TR_RE = re.compile(
    r"(\S+)\s+adı\s+için\s+ad\s+çözümleme\s+yapılandırılan\s+DNS\s+sunucularının\s+hiçbirinden\s+yanıt\s+gelmedikten\s+sonra\s+zaman\s+aşımına\s+uğradı\.?",
    re.IGNORECASE,
)

# SCM 7009 timeout (Turkish real format)
_SCM7009_TR_RE = re.compile(
    r"(.+?)\s+hizmetinin\s+bağlanması\s+beklenirken\s+zaman\s+aşımı\s*\((\d+)\s*milisaniye\)\s*oluştu\.?",
    re.IGNORECASE,
)

# SCM 7023 / 7000 service error (Turkish real format)
_SCM_FAIL_TR_RE = re.compile(
    r"(.+?)\s+hizmeti?\s+şu\s+(?:hata\s+ile\s+sona\s+erdi|hata\s+nedeniyle\s+başlatılamadı):\s*",
    re.IGNORECASE,
)

# Trilingual phrase triples: (tr, en, es)
_PHRASE_TRIPLES: tuple[tuple[str, str, str], ...] = (
    # Kernel-Power 41 (real Turkish uses 'başlatılmış' OR 'başlatıldı')
    (
        "Sistem düzgün kapatılmadan yeniden başlatılmış. Bu hatanın nedeni sistemin yanıt vermeyi durdurması, kilitlenmesi veya beklenmeyen bir şekilde güç kaybına uğramış olması olabilir.",
        "The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly.",
        "Se reinició el sistema sin apagarlo limpiamente primero. Este error puede deberse a que el sistema dejó de responder, se bloqueó o perdió energía inesperadamente.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatıldı. Bu hatanın nedeni sistemin yanıt vermeyi durdurması, kilitlenmesi veya beklenmeyen bir şekilde güç kaybına uğramış olması olabilir.",
        "The system has rebooted without cleanly shutting down first. This error could be caused if the system stopped responding, crashed, or lost power unexpectedly.",
        "Se reinició el sistema sin apagarlo limpiamente primero. Este error puede deberse a que el sistema dejó de responder, se bloqueó o perdió energía inesperadamente.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatılmış.",
        "The system has rebooted without cleanly shutting down first.",
        "Se reinició el sistema sin apagarlo limpiamente primero.",
    ),
    (
        "Sistem düzgün kapatılmadan yeniden başlatıldı.",
        "The system has rebooted without cleanly shutting down first.",
        "Se reinició el sistema sin apagarlo limpiamente primero.",
    ),
    # BugCheck 1001 tail
    ("Şuraya bir döküm kaydedildi:", "A dump was saved in:", "Se guardó un volcado en:"),
    ("Rapor Kimliği:", "Report Id:", "Id. de informe:"),
    # Application Error 1000 labels
    ("Hatalı uygulama adı:", "Faulting application name:", "Nombre de la aplicación con errores:"),
    ("Hatalı modül adı:", "Faulting module name:", "Nombre del módulo con errores:"),
    ("Özel durum kodu:", "Exception code:", "Código de excepción:"),
    ("Hata uzaklığı:", "Fault offset:", "Desplazamiento de errores:"),
    ("Hatalı işlem kimliği:", "Faulting process id:", "Identificador del proceso con errores:"),
    ("Hatalı uygulama başlangıç zamanı:", "Faulting application start time:", "Hora de inicio de la aplicación con errores:"),
    ("Hatalı uygulama yolu:", "Faulting application path:", "Ruta de acceso de la aplicación con errores:"),
    ("Hatalı modül yolu:", "Faulting module path:", "Ruta de acceso del módulo con errores:"),
    ("Hatalı paket tam adı:", "Faulting package full name:", "Nombre completo del paquete con errores:"),
    ("Hatalı paketle ilgili uygulama kimliği:", "Faulting package-relative application ID:", "Id. de aplicación relativa al paquete con errores:"),
    ("Rapor kimliği:", "Report Id:", "Id. de informe:"),
    ("zaman damgası:", "time stamp:", "marca de tiempo:"),
    (", sürüm:", ", version:", ", versión:"),
    # Service Control Manager common strings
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
    ("hizmeti beklenmedik şekilde sonlandı.", "service terminated unexpectedly.", "el servicio se terminó inesperadamente."),
    ("İstek desteklenmiyor.", "The request is not supported.", "No se admite la solicitud."),
    ("Sistem belirtilen dosyayı bulamıyor.", "The system cannot find the file specified.", "El sistema no puede encontrar el archivo especificado."),
    ("Erişim engellendi.", "Access is denied.", "Acceso denegado."),
    ("Hizmet başlatılamıyor. İşleyici geçersiz", "Service cannot be started. The handle is invalid", "No se puede iniciar el servicio. El identificador no es válido"),
    # VSS / Kernel-General 5 / Defrag
    ("Birim Gölge Kopyası Hizmeti hatası:", "Volume Shadow Copy Service error:", "Error del Servicio de instantáneas de volumen:"),
    ("Birim Gölge Kopyası Hizmeti bilgileri:", "Volume Shadow Copy Service information:", "Información del Servicio de instantáneas de volumen:"),
    ("{Kayıt Defteri Kovanı Kurtarıldı}", "{Registry Hive Recovered}", "{Subárbol del Registro recuperado}"),
    ("Kayıt defteri kovanı (dosya):", "Registry hive (file):", "Subárbol del Registro (archivo):"),
    # Windows Update 20 fallback
    (
        "Yükleme Hatası: Windows aşağıdaki güncelleştirmeyi şu hatayla yükleyemedi:",
        "Installation Failure: Windows failed to install the following update with error",
        "Error de instalación: Windows no pudo instalar la siguiente actualización con el error",
    ),
    # volmgr 161 / 162
    (
        "Döküm dosyası oluşturma, döküm oluşturma sırasındaki bir hata nedeniyle başarısız oldu.",
        "Dump file creation failed due to error during dump creation.",
        "Error al crear el archivo de volcado durante la generación del volcado.",
    ),
    ("Döküm dosyası oluşturuldu.", "Dump file generation succeeded.", "El archivo de volcado se creó correctamente."),
    # Disk / NTFS / CPU / Boot / DCOM
    ("Aygıtında bozuk bir blok var.", "The device has a bad block.", "El dispositivo tiene un bloque defectuoso."),
    ("sürücüsü denetleyici hatası algıladı.", "The driver detected a controller error.", "El controlador detectó un error de controladora."),
    ("Dosya sistemi yapısında bozulma algılandı.", "A corruption was discovered in the file system structure.", "Se detectó un daño en la estructura del sistema de archivos."),
    ("grubundaki işlemci hızı sistem üretici yazılımı tarafından sınırlandırılıyor.", "The speed of processor in group is being limited by system firmware.", "La velocidad del procesador está limitada por el firmware del sistema."),
    ("Windows hızlı başlatma şu hata durumuyla başarısız oldu:", "Windows failed fast startup with error status:", "Windows no pudo realizar el inicio rápido con el estado de error:"),
    ("uygulama özgü izin ayarları", "The application-specific permission settings", "La configuración de permisos específicos de la aplicación"),
    ("makine varsayılanı izin ayarları", "The machine-default permission settings", "La configuración de permisos predeterminada del equipo"),
    ("sunucusu belirtilen zaman aşımı süresi içinde DCOM'a kayıt olmadı.", "The server did not register with DCOM within the required timeout.", "El servidor no se registró con DCOM dentro del tiempo de espera requerido."),
    # English helper phrases (for real-PC English Event Logs viewed in TR/ES)
    ("Network link is disconnected.", "Network link is disconnected.", "El enlace de red está desconectado."),
    ("The driver \\Driver\\WudfRd failed to load for the device", "The driver \\Driver\\WudfRd failed to load for the device", "El controlador \\Driver\\WudfRd no pudo cargarse para el dispositivo"),
    ("The time service has detected that the system time needs to be", "The time service has detected that the system time needs to be", "El servicio de hora detectó que la hora del sistema debe"),
    # Security-SPP 1017 / 8233 / 1029
    ("Satın Alma Belgesi yüklenemedi.", "Failed to load Proof of Purchase.", "No se pudo cargar el comprobante de compra."),
    ("Kısmi Pkey=", "Partial Pkey=", "Clave parcial="),
    ("Ayrıntılı Hata", "Detailed Error", "Error detallado"),
    # Defrag 264
    ("Depolama iyileştiricisi", "The storage optimizer", "El optimizador de almacenamiento"),
    ("üzerindeki yeniden kırpma işlemini tamamlayamadı çünkü:", "couldn't complete retrim on the volume because:", "no pudo completar el recorte en el volumen porque:"),
    # BTHUSB 31
    (
        "Yerel bağdaştırıcı Bluetooth Düşük Enerji reklamlarının donanım filtresini desteklemek için gereken arabellek",
        "The local adapter does not support an important Low Energy controller state to support peripheral mode.",
        "El adaptador local no admite el filtrado por hardware de anuncios Bluetooth de baja energía.",
    ),
    # SCM 7038
    ("Aşağıdaki hata nedeniyle,", "Due to the following error,", "Debido al siguiente error,"),
    ("yapılandırılmış olan parolayla", "with the currently configured password", "con la contraseña configurada actualmente"),
    ("olarak oturum açamadı:", "was unable to log on as:", "no pudo iniciar sesión como:"),
)


def _lang_index(lang: str) -> int:
    if lang == "tr":
        return 0
    if lang == "es":
        return 2
    return 1


def translate_event_message(text: str, target_lang: str) -> tuple[str, bool]:
    """Translate standard Windows Event Log messages offline between TR, EN, and ES.

    Returns (result_text, was_translated).
    """
    if not text or not text.strip():
        return text or "", False

    clean = _BIDI_RE.sub("", text).strip()
    target = target_lang if target_lang in ("en", "tr", "es") else "en"
    dst_idx = _lang_index(target)

    # Event 6008
    for src_lang, pat in (("tr", _E6008_TR_RE), ("en", _E6008_EN_RE), ("es", _E6008_ES_RE)):
        m = pat.match(clean)
        if m:
            if src_lang == target:
                return text, False
            if target == "en":
                return f"The previous system shutdown at {m.group(1)} on {m.group(2)} was unexpected.", True
            if target == "es":
                return f"El apagado anterior del sistema a las {m.group(1)} el {m.group(2)} fue inesperado.", True
            return f"{m.group(1)}, {m.group(2)} tarihinde gerçekleşen önceki sistem kapanışı beklenmiyordu.", True

    # Display 4101
    for src_lang, pat in (("tr", _D4101_TR_RE), ("en", _D4101_EN_RE), ("es", _D4101_ES_RE)):
        m = pat.match(clean)
        if m:
            if src_lang == target:
                return text, False
            if target == "en":
                return f"Display driver {m.group(1)} stopped responding and has successfully recovered.", True
            if target == "es":
                return f"El controlador de pantalla {m.group(1)} dejó de responder y se recuperó correctamente.", True
            return f"Görüntü sürücüsü {m.group(1)} yanıt vermeyi kesti ve başarıyla bu durumdan kurtuldu.", True

    out = clean
    changed = False

    # Application Hang 1002
    for src_lang, pat in (("tr", _H1002_TR_RE), ("en", _H1002_EN_RE), ("es", _H1002_ES_RE)):
        m = pat.search(out)
        if m and src_lang != target:
            if target == "en":
                rep = f"The program {m.group(1)} version {m.group(2)} stopped interacting with Windows and was closed."
            elif target == "es":
                rep = f"El programa {m.group(1)} versión {m.group(2)} dejó de interactuar con Windows y se cerró."
            else:
                rep = f"{m.group(1)} programının {m.group(2)} sürümü Windows ile etkileşimi durdurdu ve kapatıldı."
            out = pat.sub(rep, out)
            changed = True
            break

    # BugCheck 1001
    for src_lang, pat in (("tr", _BC1001_TR_RE), ("en", _BC1001_EN_RE), ("es", _BC1001_ES_RE)):
        m = pat.search(out)
        if m and src_lang != target:
            if target == "en":
                rep_fn = lambda mm: f"The computer has rebooted from a bugcheck. The bugcheck was: {mm.group(1)}"
            elif target == "es":
                rep_fn = lambda mm: f"El equipo se reinició después de una comprobación de errores. La comprobación de errores fue: {mm.group(1)}"
            else:
                rep_fn = lambda mm: f"Bilgisayar bir hata denetiminden yeniden başlatıldı. Hata denetimi: {mm.group(1)}"
            out = pat.sub(rep_fn, out)
            changed = True
            break

    # Turkish real-world templates -> EN / ES
    if target != "tr":
        m_wu = _WU20_TR_RE.search(out)
        if m_wu:
            if target == "en":
                out = _WU20_TR_RE.sub(lambda mm: f"Installation Failure: Windows failed to install the following update with error {mm.group(1)}: {mm.group(2)}", out)
            else:
                out = _WU20_TR_RE.sub(lambda mm: f"Error de instalación: Windows no pudo instalar la siguiente actualización con el error {mm.group(1)}: {mm.group(2)}", out)
            changed = True

        m_dns = _DNS1014_TR_RE.search(out)
        if m_dns:
            if target == "en":
                out = _DNS1014_TR_RE.sub(lambda mm: f"Name resolution for the name {mm.group(1)} timed out after none of the configured DNS servers responded.", out)
            else:
                out = _DNS1014_TR_RE.sub(lambda mm: f"La resolución de nombres para {mm.group(1)} agotó el tiempo de espera porque ningún servidor DNS respondió.", out)
            changed = True

        m_scm_to = _SCM7009_TR_RE.search(out)
        if m_scm_to:
            if target == "en":
                out = _SCM7009_TR_RE.sub(lambda mm: f"A timeout was reached ({mm.group(2)} milliseconds) while waiting for the {mm.group(1)} service to connect.", out)
            else:
                out = _SCM7009_TR_RE.sub(lambda mm: f"Se alcanzó el tiempo de espera ({mm.group(2)} milisegundos) al esperar la conexión del servicio {mm.group(1)}.", out)
            changed = True

        m_scm_f = _SCM_FAIL_TR_RE.search(out)
        if m_scm_f:
            if target == "en":
                out = _SCM_FAIL_TR_RE.sub(lambda mm: f"The {mm.group(1)} service terminated/failed to start with the following error: ", out)
            else:
                out = _SCM_FAIL_TR_RE.sub(lambda mm: f"El servicio {mm.group(1)} finalizó o no pudo iniciarse con el siguiente error: ", out)
            changed = True

    # Phrase-level replacement across all 3 languages (never replace target with itself)
    for triple in _PHRASE_TRIPLES:
        dst_phrase = triple[dst_idx]
        for src_idx, src_phrase in enumerate(triple):
            if src_idx == dst_idx or src_phrase == dst_phrase:
                continue
            if src_phrase in out:
                out = out.replace(src_phrase, dst_phrase)
                changed = True

    return (out, True) if changed else (text, False)
