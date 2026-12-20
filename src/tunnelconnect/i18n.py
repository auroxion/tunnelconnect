"""Four languages, and which way their text runs.

The app is for people who read Arabic, English, French or Spanish, and the
window is the only thing they see, so its words live here instead of in the
paint code. A string with no entry falls back to the English one, which means a
new label is never a blank line and a translation can be added without touching
the window.

Arabic is written right to left. That is more than a translated string: the
window mirrors its header buttons and its list rows, and Qt is told the layout
direction so menus, dialogs and message boxes follow on their own.
"""

from __future__ import annotations

#: The languages the window offers, in the order the picker shows them. The
#: name is written in its own language, because that is what somebody looking
#: for their own language reads first.
LANGUAGES: dict[str, str] = {
    "en": "English",
    "ar": "العربية",
    "fr": "Français",
    "es": "Español",
}

DEFAULT = "en"

#: Where the chosen language is kept between launches.
SETTING = "language"

#: Languages written right to left.
RTL = frozenset({"ar"})

_current = DEFAULT

#: English is the source text: an entry is only needed for the others.
CATALOG: dict[str, dict[str, str]] = {
    "ar": {
        # the header and the menu
        "Menu": "القائمة",
        "Back": "رجوع",
        "Logs": "السجلات",
        "Close": "إغلاق",
        "Minimize": "تصغير",
        "Quit": "خروج",
        "Import config…": "استيراد إعداد…",
        "Import config": "استيراد إعداد",
        "Paste config": "لصق إعداد",
        "Delete config…": "حذف الإعداد…",
        "Copy logs": "نسخ السجلات",
        "About": "حول",
        "Details": "التفاصيل",
        "Legal": "قانوني",
        "Check for updates": "التحقق من التحديثات",
        "Language": "اللغة",
        "Copy": "نسخ",
        # the disc and the status line
        "Connect": "اتصال",
        "Disconnect": "قطع الاتصال",
        "Ready": "جاهز",
        "Connecting": "جارٍ الاتصال",
        "Connected": "متصل",
        "Disconnecting": "جارٍ قطع الاتصال",
        "Failed": "فشل",
        "Limited": "محدود",
        "Reconnecting": "إعادة الاتصال",
        "Still reconnecting": "ما زال يحاول الاتصال",
        "healthy": "سليم",
        # the dropdown and the idle line
        "No profile loaded": "لا يوجد إعداد محمّل",
        "Choose a profile": "اختر إعدادًا",
        "drag a config file here to load a profile": "اسحب ملف إعداد إلى هنا لتحميل بروفايل",
        # files and messages
        "Cannot open that file": "لا يمكن فتح هذا الملف",
        "Cannot open those files": "لا يمكن فتح هذه الملفات",
        "TunnelConnect logs": "سجلات TunnelConnect",
        "TunnelConnect does not import this kind of config file.":
            "TunnelConnect لا يستورد هذا النوع من ملفات الإعداد.",
        # first launch
        "Choose your language": "اختر لغتك",
        "You can change this later from the menu.": "يمكنك تغييرها لاحقًا من القائمة.",
        # the update prompt
        "Update available": "يتوفر تحديث",
        "Download": "تنزيل",
        "Later": "لاحقًا",
        "Skip this version": "تخطَّ هذا الإصدار",
        # the profile manager
        "Profiles": "البروفايلات",
        "Import": "استيراد",
        "Export": "تصدير",
        "Delete": "حذف",
        "Delete selected": "حذف المحدد",
        "Delete dead": "حذف المعطّل",
        "Test": "اختبار",
        "Sort by": "الترتيب حسب",
        "Name": "الاسم",
        "Ping": "زمن الاستجابة",
        "Protocol": "البروتوكول",
        "Endpoint": "العنوان",
        "No profiles yet": "لا توجد بروفايلات بعد",
        "Working…": "جارٍ العمل…",
        "dead": "معطّل",
        "alive": "يعمل",
        "untested": "لم يُختبر",
        "Disconnect first: the tunnel is running on a config.": "اقطع الاتصال أولًا: النفق يعمل على أحد الإعدادات.",
    },
    "fr": {
        "Menu": "Menu",
        "Back": "Retour",
        "Logs": "Journaux",
        "Close": "Fermer",
        "Minimize": "Réduire",
        "Quit": "Quitter",
        "Import config…": "Importer une config…",
        "Import config": "Importer une config",
        "Paste config": "Coller une config",
        "Delete config…": "Supprimer la config…",
        "Copy logs": "Copier les journaux",
        "About": "À propos",
        "Details": "Détails",
        "Legal": "Mentions légales",
        "Check for updates": "Vérifier les mises à jour",
        "Language": "Langue",
        "Copy": "Copier",
        "Connect": "Connecter",
        "Disconnect": "Déconnecter",
        "Ready": "Prêt",
        "Connecting": "Connexion",
        "Connected": "Connecté",
        "Disconnecting": "Déconnexion",
        "Failed": "Échec",
        "Limited": "Limité",
        "Reconnecting": "Reconnexion",
        "Still reconnecting": "Toujours en reconnexion",
        "healthy": "sain",
        "No profile loaded": "Aucun profil chargé",
        "Choose a profile": "Choisir un profil",
        "drag a config file here to load a profile": "glissez un fichier de config ici pour charger un profil",
        "Cannot open that file": "Impossible d'ouvrir ce fichier",
        "Cannot open those files": "Impossible d'ouvrir ces fichiers",
        "TunnelConnect logs": "Journaux de TunnelConnect",
        "TunnelConnect does not import this kind of config file.":
            "TunnelConnect n'importe pas ce type de fichier de configuration.",
        "Choose your language": "Choisissez votre langue",
        "You can change this later from the menu.": "Vous pourrez la changer plus tard depuis le menu.",
        "Update available": "Mise à jour disponible",
        "Download": "Télécharger",
        "Later": "Plus tard",
        "Skip this version": "Ignorer cette version",
        "Profiles": "Profils",
        "Import": "Importer",
        "Export": "Exporter",
        "Delete": "Supprimer",
        "Delete selected": "Supprimer la sélection",
        "Delete dead": "Supprimer les profils morts",
        "Test": "Tester",
        "Sort by": "Trier par",
        "Name": "Nom",
        "Ping": "Latence",
        "Protocol": "Protocole",
        "Endpoint": "Adresse",
        "No profiles yet": "Aucun profil pour l'instant",
        "Working…": "En cours…",
        "dead": "mort",
        "alive": "actif",
        "untested": "non testé",
        "Disconnect first: the tunnel is running on a config.":
            "Déconnectez d'abord : le tunnel tourne sur un profil.",
    },
    "es": {
        "Menu": "Menú",
        "Back": "Atrás",
        "Logs": "Registros",
        "Close": "Cerrar",
        "Minimize": "Minimizar",
        "Quit": "Salir",
        "Import config…": "Importar configuración…",
        "Import config": "Importar configuración",
        "Paste config": "Pegar configuración",
        "Delete config…": "Eliminar configuración…",
        "Copy logs": "Copiar registros",
        "About": "Acerca de",
        "Details": "Detalles",
        "Legal": "Legal",
        "Check for updates": "Buscar actualizaciones",
        "Language": "Idioma",
        "Copy": "Copiar",
        "Connect": "Conectar",
        "Disconnect": "Desconectar",
        "Ready": "Listo",
        "Connecting": "Conectando",
        "Connected": "Conectado",
        "Disconnecting": "Desconectando",
        "Failed": "Error",
        "Limited": "Limitado",
        "Reconnecting": "Reconectando",
        "Still reconnecting": "Sigue reconectando",
        "healthy": "estable",
        "No profile loaded": "Ningún perfil cargado",
        "Choose a profile": "Elegir un perfil",
        "drag a config file here to load a profile": "arrastra un archivo de configuración aquí para cargar un perfil",
        "Cannot open that file": "No se puede abrir ese archivo",
        "Cannot open those files": "No se pueden abrir esos archivos",
        "TunnelConnect logs": "Registros de TunnelConnect",
        "TunnelConnect does not import this kind of config file.":
            "TunnelConnect no importa este tipo de archivo de configuración.",
        "Choose your language": "Elige tu idioma",
        "You can change this later from the menu.": "Puedes cambiarlo más tarde desde el menú.",
        "Update available": "Actualización disponible",
        "Download": "Descargar",
        "Later": "Más tarde",
        "Skip this version": "Omitir esta versión",
        "Profiles": "Perfiles",
        "Import": "Importar",
        "Export": "Exportar",
        "Delete": "Eliminar",
        "Delete selected": "Eliminar seleccionados",
        "Delete dead": "Eliminar los que no responden",
        "Test": "Probar",
        "Sort by": "Ordenar por",
        "Name": "Nombre",
        "Ping": "Latencia",
        "Protocol": "Protocolo",
        "Endpoint": "Dirección",
        "No profiles yet": "Todavía no hay perfiles",
        "Working…": "Trabajando…",
        "dead": "sin respuesta",
        "alive": "activo",
        "untested": "sin probar",
        "Disconnect first: the tunnel is running on a config.":
            "Desconecta primero: el túnel está usando un perfil.",
    },
}


def languages() -> dict[str, str]:
    """Every language the window offers, code to its own name."""
    return dict(LANGUAGES)


def current() -> str:
    return _current


def set_language(code: str) -> None:
    """Choose the language. An unknown code falls back to the default."""
    global _current
    _current = code if code in LANGUAGES else DEFAULT


def is_rtl(code: str | None = None) -> bool:
    return (code or _current) in RTL


def tr(text: str) -> str:
    """The text in the current language, or the English one when it has none."""
    if _current == DEFAULT:
        return text
    return CATALOG.get(_current, {}).get(text, text)


def system_default() -> str:
    """The language to preselect, from the desktop's own locale.

    English when the desktop speaks something this app does not, so a person who
    skips the question gets a window they can read rather than a guess.
    """
    try:
        from PySide6.QtCore import QLocale

        name = QLocale.system().name()  # e.g. "ar_MA", "fr_FR"
        code = name.split("_", 1)[0].lower()
    except Exception:  # no Qt is not a reason to fail
        return DEFAULT
    return code if code in LANGUAGES else DEFAULT
