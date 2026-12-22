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
        "TunnelConnect {version} is saved to\n{path}\n\nIt could not be checked against the digest GitHub reports, so it was not opened. Verify it before running it.": "حُفظ TunnelConnect {version} في\n{path}\n\nتعذّر التحقق من مطابقته للبصمة التي يعلنها GitHub، لذلك لم يُفتح. تحقّق منه قبل تشغيله.",
        # the header and the menu
        "Menu": "القائمة",
        "Back": "رجوع",
        "Logs": "السجلات",
        "Close": "إغلاق",
        "Minimize": "تصغير",
        "Quit": "خروج",
        "Import config…": "استيراد ملف إعداد…",
        "Import config": "استيراد ملف إعداد",
        "Paste config": "لصق إعداد",
        "Delete config…": "حذف الإعداد…",
        "Copy logs": "نسخ السجلات",
        "About": "حول",
        "Details": "التفاصيل",
        "Legal": "المعلومات القانونية",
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
        "Reconnecting": "جارٍ إعادة الاتصال",
        "Still reconnecting": "ما زال يعيد الاتصال",
        "healthy": "سليم",
        "Tunnel up": "النفق يعمل",
        "DNS not working": "خدمة الأسماء لا تعمل",
        "Tunnel up, DNS not working": "النفق يعمل وخدمة الأسماء لا تعمل",
        "Names are not resolving, so some apps will not load":
            "لا يمكن تحويل الأسماء إلى عناوين، لذا بعض التطبيقات لن تعمل",
        # the dropdown and the idle line
        "No profile loaded": "لا يوجد إعداد محمّل",
        "Choose a profile": "اختر إعدادًا",
        "drag a config file here to load a profile": "اسحب ملف إعداد إلى هنا لتحميل إعداد",
        # files and messages
        "Cannot open that file": "لا يمكن فتح هذا الملف",
        "Cannot open those files": "لا يمكن فتح هذه الملفات",
        # a locked config and the passphrase it needs
        "This config is locked": "هذا الإعداد مقفل",
        "Enter the passphrase this config was exported with.": "أدخل عبارة المرور التي صُدِّر بها هذا الإعداد.",
        "Unlock": "فتح",
        "That passphrase did not open this config. Try again.": "عبارة المرور هذه لم تفتح الإعداد. حاول مرة أخرى.",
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
        "Delete dead": "حذف غير المستجيب",
        "Test": "اختبار",
        "Sort by": "الترتيب حسب",
        "Name": "الاسم",
        "Ping": "زمن الاستجابة",
        "Protocol": "البروتوكول",
        "Endpoint": "العنوان",
        "No profiles yet": "لا توجد بروفايلات بعد",
        "Working…": "جارٍ العمل…",
        "dead": "لا يستجيب",
        "alive": "يعمل",
        "untested": "لم يُختبر",
        "Disconnect first: the tunnel is running on a config.": "اقطع الاتصال أولًا: النفق يعمل على أحد الإعدادات.",
        # the disc, the tray and the menu items that were still English
        "Connect / disconnect": "اتصال / قطع الاتصال",
        "Open app": "فتح التطبيق",
        # the update prompt
        "TunnelConnect {version} is available": "TunnelConnect {version} متوفر الآن",
        "You have {version}": "لديك {version}",
        "No release notes were published for this version.": "لم تُنشر ملاحظات إصدار لهذه النسخة.",
        "Downloads {asset} and opens it. Nothing is installed for you.":
            "ينزّل {asset} ويفتحه. لا شيء يُثبَّت نيابةً عنك.",
        "Downloaded": "تم التنزيل",
        "TunnelConnect {version} is saved to\n{path}\n\nThe installer is open.":
            "حُفظ TunnelConnect {version} في\n{path}\n\nالمثبّت مفتوح.",
        "TunnelConnect {version} is saved to\n{path}\n\nNothing was installed.":
            "حُفظ TunnelConnect {version} في\n{path}\n\nلم يُثبَّت شيء.",
        "Update not downloaded": "لم يُنزَّل التحديث",
        # the check somebody asks for, from the menu
        "Checking for updates…": "جارٍ التحقق من التحديثات…",
        "Cancel": "إلغاء",
        "Update check cancelled": "أُلغي التحقق من التحديثات",
        "You are up to date": "لديك أحدث إصدار",
        "TunnelConnect {version} is the newest version.": "TunnelConnect {version} هو أحدث إصدار.",
        "Could not check for updates": "تعذّر التحقق من التحديثات",
        # deleting a config
        "Delete config": "حذف الإعداد",
        'Delete "{name}" ({kind} · {endpoint})?': 'حذف "{name}" ({kind} · {endpoint})؟',
        "It is removed from TunnelConnect. The file it was imported from stays where it is, so you can import it again.":
            "سيُحذف من TunnelConnect. الملف الذي استُورد منه يبقى في مكانه، فيمكنك استيراده مرة أخرى.",
        # the details sheet
        "version": "الإصدار",
        "platform": "النظام",
        "profile": "الإعداد",
        "kind": "النوع",
        "endpoint": "العنوان",
        "full device needs:": "متطلبات الوضع الكامل:",
        # the licences screen
        "Licences": "التراخيص",
        "TunnelConnect is licensed under Apache-2.0. The cores it carries keep their own licences, and each text is below.":
            "TunnelConnect مرخّص بموجب Apache-2.0. النوى التي يحملها تحتفظ بتراخيصها الخاصة، وكل نص منها أدناه.",
        "This build carries no licence files.": "هذه النسخة لا تحمل ملفات تراخيص.",
        # reconnecting, and the file dialog
        "internet stays blocked until it connects or you disconnect":
            "يبقى الإنترنت محجوبًا حتى يتصل أو تقطع الاتصال",
        "needs a core": "يحتاج نواة",
        "bad config": "إعداد غير صالح",
        "password rejected": "رُفضت كلمة المرور",
        "kill switch": "مفتاح الإيقاف",
        "needs wintun": "يحتاج Wintun",
        "no TUN device": "لا يوجد جهاز TUN",
        "tunnel not passing traffic": "النفق لا يمرر البيانات",
        "DNS did not answer": "لم يستجب DNS",
        "timed out": "انتهت المهلة",
        "connection refused": "رُفض الاتصال",
        "cannot resolve": "تعذّر تحليل اسم النطاق",
        "no endpoint": "لا يوجد عنوان",
        "connect error": "خطأ في الاتصال",
        "Testing…": "جارٍ الاختبار…",
        "testing…": "قيد الاختبار…",
        "queued": "في الانتظار",
        "Copied!": "تم النسخ!",
        "{count} profiles": "{count} بروفايل",
        "Made by: {name}": "صنعه: {name}",
        "Tunnel configs": "ملفات إعداد Tunnel",
        "All files": "كل الملفات",
    },
    "fr": {
        "TunnelConnect {version} is saved to\n{path}\n\nIt could not be checked against the digest GitHub reports, so it was not opened. Verify it before running it.": "TunnelConnect {version} est enregistré dans\n{path}\n\nIl n'a pas pu être vérifié par rapport à l'empreinte annoncée par GitHub, il n'a donc pas été ouvert. Vérifiez-le avant de l'exécuter.",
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
        "healthy": "stable",
        "Tunnel up": "Tunnel actif",
        "DNS not working": "DNS ne fonctionne pas",
        "Tunnel up, DNS not working": "Tunnel actif, DNS ne fonctionne pas",
        "Names are not resolving, so some apps will not load":
            "Les noms ne se résolvent pas, donc certaines applications ne se chargeront pas",
        "No profile loaded": "Aucun profil chargé",
        "Choose a profile": "Choisir un profil",
        "drag a config file here to load a profile": "glissez un fichier de config ici pour charger un profil",
        "Cannot open that file": "Impossible d'ouvrir ce fichier",
        "Cannot open those files": "Impossible d'ouvrir ces fichiers",
        # a locked config and the passphrase it needs
        "This config is locked": "Cette configuration est verrouillée",
        "Enter the passphrase this config was exported with.": "Saisissez la phrase secrète avec laquelle cette configuration a été exportée.",
        "Unlock": "Déverrouiller",
        "That passphrase did not open this config. Try again.": "Cette phrase secrète n'a pas ouvert cette configuration. Réessayez.",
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
        "Delete dead": "Supprimer ceux qui ne répondent pas",
        "Test": "Tester",
        "Sort by": "Trier par",
        "Name": "Nom",
        "Ping": "Latence",
        "Protocol": "Protocole",
        "Endpoint": "Adresse",
        "No profiles yet": "Aucun profil pour l'instant",
        "Working…": "En cours…",
        "dead": "sans réponse",
        "alive": "actif",
        "untested": "non testé",
        "Disconnect first: the tunnel is running on a config.":
            "Déconnectez d'abord : le tunnel tourne sur un profil.",
        # the disc, the tray and the menu items that were still English
        "Connect / disconnect": "Connecter / déconnecter",
        "Open app": "Ouvrir l'application",
        # the update prompt
        "TunnelConnect {version} is available": "TunnelConnect {version} est disponible",
        "You have {version}": "Vous avez {version}",
        "No release notes were published for this version.":
            "Aucune note de version n'a été publiée pour cette mise à jour.",
        "Downloads {asset} and opens it. Nothing is installed for you.":
            "Télécharge {asset} et l'ouvre. Rien n'est installé à votre place.",
        "Downloaded": "Téléchargé",
        "TunnelConnect {version} is saved to\n{path}\n\nThe installer is open.":
            "TunnelConnect {version} est enregistré dans\n{path}\n\nL'installateur est ouvert.",
        "TunnelConnect {version} is saved to\n{path}\n\nNothing was installed.":
            "TunnelConnect {version} est enregistré dans\n{path}\n\nRien n'a été installé.",
        "Update not downloaded": "Mise à jour non téléchargée",
        # the check somebody asks for, from the menu
        "Checking for updates…": "Vérification des mises à jour…",
        "Cancel": "Annuler",
        "Update check cancelled": "Vérification annulée",
        "You are up to date": "Vous êtes à jour",
        "TunnelConnect {version} is the newest version.": "TunnelConnect {version} est la version la plus récente.",
        "Could not check for updates": "Impossible de vérifier les mises à jour",
        # deleting a config
        "Delete config": "Supprimer la config",
        'Delete "{name}" ({kind} · {endpoint})?': 'Supprimer « {name} » ({kind} · {endpoint}) ?',
        "It is removed from TunnelConnect. The file it was imported from stays where it is, so you can import it again.":
            "Il est retiré de TunnelConnect. Le fichier d'origine reste où il est, vous pouvez donc l'importer à nouveau.",
        # the details sheet
        "version": "version",
        "platform": "système",
        "profile": "profil",
        "kind": "type",
        "endpoint": "adresse",
        "full device needs:": "le mode complet demande :",
        # the licences screen
        "Licences": "Licences",
        "TunnelConnect is licensed under Apache-2.0. The cores it carries keep their own licences, and each text is below.":
            "TunnelConnect est sous licence Apache-2.0. Les cœurs qu'il embarque gardent leurs propres licences, et chaque texte est ci-dessous.",
        "This build carries no licence files.": "Cette version ne contient aucun fichier de licence.",
        # reconnecting, and the file dialog
        "internet stays blocked until it connects or you disconnect":
            "internet reste bloqué jusqu'à la connexion, ou jusqu'à ce que vous déconnectiez",
        "needs a core": "cœur manquant",
        "bad config": "config invalide",
        "password rejected": "mot de passe refusé",
        "kill switch": "kill switch",
        "needs wintun": "Wintun manquant",
        "no TUN device": "pas de périphérique TUN",
        "tunnel not passing traffic": "le tunnel ne fait pas passer le trafic",
        "DNS did not answer": "le DNS n'a pas répondu",
        "timed out": "délai dépassé",
        "connection refused": "connexion refusée",
        "cannot resolve": "nom introuvable",
        "no endpoint": "pas d'adresse",
        "connect error": "erreur de connexion",
        "Testing…": "Test en cours…",
        "testing…": "test en cours…",
        "queued": "en attente",
        "Copied!": "Copié !",
        "{count} profiles": "{count} profils",
        "Made by: {name}": "Réalisé par : {name}",
        "Tunnel configs": "Configs Tunnel",
        "All files": "Tous les fichiers",
    },
    "es": {
        "TunnelConnect {version} is saved to\n{path}\n\nIt could not be checked against the digest GitHub reports, so it was not opened. Verify it before running it.": "TunnelConnect {version} se guardó en\n{path}\n\nNo se pudo comprobar con la huella que publica GitHub, así que no se abrió. Verifícalo antes de ejecutarlo.",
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
        "Legal": "Aviso legal",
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
        "Tunnel up": "Túnel activo",
        "DNS not working": "El DNS no funciona",
        "Tunnel up, DNS not working": "Túnel activo, el DNS no funciona",
        "Names are not resolving, so some apps will not load":
            "Los nombres no se resuelven, así que algunas aplicaciones no cargarán",
        "No profile loaded": "Ningún perfil cargado",
        "Choose a profile": "Elegir un perfil",
        "drag a config file here to load a profile": "arrastra un archivo de configuración aquí para cargar un perfil",
        "Cannot open that file": "No se puede abrir ese archivo",
        "Cannot open those files": "No se pueden abrir esos archivos",
        # a locked config and the passphrase it needs
        "This config is locked": "Esta configuración está bloqueada",
        "Enter the passphrase this config was exported with.": "Escribe la frase de paso con la que se exportó esta configuración.",
        "Unlock": "Desbloquear",
        "That passphrase did not open this config. Try again.": "Esa frase de paso no abrió esta configuración. Inténtalo de nuevo.",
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
        # the disc, the tray and the menu items that were still English
        "Connect / disconnect": "Conectar / desconectar",
        "Open app": "Abrir la aplicación",
        # the update prompt
        "TunnelConnect {version} is available": "TunnelConnect {version} ya está disponible",
        "You have {version}": "Tienes {version}",
        "No release notes were published for this version.":
            "No se publicaron notas para esta versión.",
        "Downloads {asset} and opens it. Nothing is installed for you.":
            "Descarga {asset} y lo abre. No se instala nada por ti.",
        "Downloaded": "Descargado",
        "TunnelConnect {version} is saved to\n{path}\n\nThe installer is open.":
            "TunnelConnect {version} se guardó en\n{path}\n\nEl instalador está abierto.",
        "TunnelConnect {version} is saved to\n{path}\n\nNothing was installed.":
            "TunnelConnect {version} se guardó en\n{path}\n\nNo se instaló nada.",
        "Update not downloaded": "Actualización no descargada",
        # the check somebody asks for, from the menu
        "Checking for updates…": "Buscando actualizaciones…",
        "Cancel": "Cancelar",
        "Update check cancelled": "Búsqueda cancelada",
        "You are up to date": "Estás al día",
        "TunnelConnect {version} is the newest version.": "TunnelConnect {version} es la versión más reciente.",
        "Could not check for updates": "No se pudieron buscar actualizaciones",
        # deleting a config
        "Delete config": "Eliminar la configuración",
        'Delete "{name}" ({kind} · {endpoint})?': '¿Eliminar "{name}" ({kind} · {endpoint})?',
        "It is removed from TunnelConnect. The file it was imported from stays where it is, so you can import it again.":
            "Se quita de TunnelConnect. El archivo del que se importó se queda donde está, así que puedes volver a importarlo.",
        # the details sheet
        "version": "versión",
        "platform": "sistema",
        "profile": "perfil",
        "kind": "tipo",
        "endpoint": "dirección",
        "full device needs:": "el modo completo necesita:",
        # the licences screen
        "Licences": "Licencias",
        "TunnelConnect is licensed under Apache-2.0. The cores it carries keep their own licences, and each text is below.":
            "TunnelConnect tiene licencia Apache-2.0. Los núcleos que incluye conservan sus propias licencias, y cada texto está abajo.",
        "This build carries no licence files.": "Esta versión no incluye archivos de licencia.",
        # reconnecting, and the file dialog
        "internet stays blocked until it connects or you disconnect":
            "internet sigue bloqueado hasta que conecte o desconectes",
        "needs a core": "falta el núcleo",
        "bad config": "configuración no válida",
        "password rejected": "contraseña rechazada",
        "kill switch": "kill switch",
        "needs wintun": "falta Wintun",
        "no TUN device": "no hay dispositivo TUN",
        "tunnel not passing traffic": "el túnel no pasa tráfico",
        "DNS did not answer": "el DNS no respondió",
        "timed out": "se agotó el tiempo",
        "connection refused": "conexión rechazada",
        "cannot resolve": "no se pudo resolver",
        "no endpoint": "sin dirección",
        "connect error": "error de conexión",
        "Testing…": "Probando…",
        "testing…": "probando…",
        "queued": "en cola",
        "Copied!": "¡Copiado!",
        "{count} profiles": "{count} perfiles",
        "Made by: {name}": "Hecho por: {name}",
        "Tunnel configs": "Configuraciones de Tunnel",
        "All files": "Todos los archivos",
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
