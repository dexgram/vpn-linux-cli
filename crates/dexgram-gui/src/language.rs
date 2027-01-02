mod de;
mod en;
mod es;
mod fr;

#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum Language {
    #[serde(rename = "en")]
    English,
    #[serde(rename = "fr")]
    French,
    #[serde(rename = "es")]
    Spanish,
    #[serde(rename = "de")]
    German,
}

impl Language {
    pub fn system() -> Self {
        Self::preferred(sys_locale::get_locales())
    }

    fn preferred(locales: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        for locale in locales {
            let tag = locale.as_ref().split(['-', '_', '.']).next();
            for (code, language) in [
                ("en", Self::English),
                ("fr", Self::French),
                ("es", Self::Spanish),
                ("de", Self::German),
            ] {
                if tag.is_some_and(|value| value.eq_ignore_ascii_case(code)) {
                    return language;
                }
            }
        }
        Self::English
    }

    pub fn text(self) -> &'static Text {
        match self {
            Self::English => &en::TEXT,
            Self::French => &fr::TEXT,
            Self::Spanish => &es::TEXT,
            Self::German => &de::TEXT,
        }
    }
}

pub struct Text {
    #[cfg(not(target_os = "linux"))]
    pub uninstall: &'static str,
    #[cfg(not(target_os = "linux"))]
    pub recover: &'static str,
    #[cfg(not(target_os = "linux"))]
    pub removal_warning: &'static str,
    #[cfg(not(target_os = "linux"))]
    pub removal_error: &'static str,
    pub settings_error: &'static str,
    pub hide: &'static str,
    pub minimize: &'static str,
    pub connection: &'static str,
    pub servers: &'static str,
    pub country: &'static str,
    pub countries: &'static str,
    pub account: &'static str,
    pub invalid_number: &'static str,
    pub denied: &'static str,
    pub launch: &'static str,
    pub cleanup: &'static str,
    pub install: &'static str,
    pub missing: &'static str,
    pub rejected: &'static str,
    pub no_match: &'static str,
    pub unavailable: &'static str,
    pub invalid_reply: &'static str,
    pub authorization: &'static str,
    pub timeout: &'static str,
    pub finding: &'static str,
    pub system_selection: &'static str,
    pub automatic: &'static str,
    pub other_session: &'static str,
    pub view_profile: &'static str,
    pub system_access: &'static str,
    pub checking: &'static str,
    pub connecting: &'static str,
    pub stopping: &'static str,
    pub starting: &'static str,
    pub unconfigured: &'static str,
    pub unknown: &'static str,
    pub enabled: &'static str,
    pub disabled: &'static str,
    pub kill_switch: &'static str,
    pub check_dns: &'static str,
    pub default_dns: &'static str,
    pub custom: &'static str,
    pub blocked: &'static str,
    pub rules_present: &'static str,
    pub no_rules: &'static str,
    pub firewall: &'static str,
    pub scope: &'static str,
    pub apps: &'static str,
    pub protocol: &'static str,
    pub system_error: &'static str,
    pub personal_error: &'static str,
    pub lan_warning: &'static str,
    pub dns_warning: &'static str,
    pub profile_error: &'static str,
    pub tun_required: &'static str,
    pub search: &'static str,
    pub loading: &'static str,
    pub view_account: &'static str,
    pub switch_hint: &'static str,
    pub connect_hint: &'static str,
    pub reset_selection: &'static str,
    pub more: &'static str,
    pub empty: &'static str,
    pub server: &'static str,
    pub reading: &'static str,
    pub no_account: &'static str,
    pub add_hint: &'static str,
    pub profile_unavailable: &'static str,
    pub permissions: &'static str,
    pub configured: &'static str,
    pub root_file: &'static str,
    pub keyring: &'static str,
    pub plain_file: &'static str,
    pub root_warning: &'static str,
    pub keyring_hint: &'static str,
    pub replace: &'static str,
    pub save: &'static str,
    pub number: &'static str,
    pub forget_prompt: &'static str,
    pub cancel: &'static str,
    pub forget: &'static str,
    pub updating: &'static str,
    pub disconnect_hint: &'static str,
    pub group_hint: &'static str,
    pub forget_personal: &'static str,
    pub system: &'static str,
    pub light: &'static str,
    pub dark: &'static str,
    pub system_hint: &'static str,
    pub personal_hint: &'static str,
    pub profile: &'static str,
    pub appearance: &'static str,
    pub next_protocol: &'static str,
    pub settings: &'static str,
    pub bootstrap: &'static str,
    pub api: &'static str,
    pub tunnel_rules: &'static str,
    pub system_firewall: &'static str,
    pub lockdown: &'static str,
    pub exclusions: &'static str,
    pub active: &'static str,
    pub none: &'static str,
    pub connect: &'static str,
    pub disconnect: &'static str,
    pub add: &'static str,
    pub retry: &'static str,
    pub wait: &'static str,
    pub open: &'static str,
    pub quit: &'static str,
    pub system_vpn: &'static str,
    pub personal_proxy: &'static str,
    pub connected: &'static str,
    pub verifying: &'static str,
    pub recovering: &'static str,
    pub disconnecting: &'static str,
    pub disconnected: &'static str,
    pub unknown_status: &'static str,
    pub digits: &'static str,
    pub language: &'static str,
    pub reconnect_hint: &'static str,
    pub exit_ip: &'static str,
    pub ip_failed: &'static str,
}

impl Language {
    pub fn city(self, location: &crate::model::Location) -> &str {
        let original = location.name();
        let Some(city) = location.city.as_deref() else {
            return original;
        };
        let names = match (location.country.as_str(), city) {
            ("AT", "Vienna" | "Vienne" | "Viena" | "Wien") => ("Vienna", "Vienne", "Viena", "Wien"),
            ("BE", "Brussels" | "Bruxelles" | "Bruselas" | "Brüssel" | "Brussel") => {
                ("Brussels", "Bruxelles", "Bruselas", "Brüssel")
            }
            ("BE", "Antwerp" | "Anvers" | "Amberes" | "Antwerpen") => {
                ("Antwerp", "Anvers", "Amberes", "Antwerpen")
            }
            ("CA", "Quebec" | "Québec") => ("Quebec", "Québec", "Quebec", "Québec"),
            ("CA", "Montreal" | "Montréal") => ("Montreal", "Montréal", "Montreal", "Montreal"),
            ("CH", "Geneva" | "Genève" | "Ginebra" | "Genf") => {
                ("Geneva", "Genève", "Ginebra", "Genf")
            }
            ("CH", "Zurich" | "Zúrich" | "Zürich") => ("Zurich", "Zurich", "Zúrich", "Zürich"),
            ("CZ", "Prague" | "Praga" | "Prag" | "Praha") => ("Prague", "Prague", "Praga", "Prag"),
            ("DE", "Munich" | "Múnich" | "München") => ("Munich", "Munich", "Múnich", "München"),
            ("DE", "Cologne" | "Colonia" | "Köln") => ("Cologne", "Cologne", "Colonia", "Köln"),
            ("DE", "Frankfurt" | "Francfort" | "Fráncfort") => {
                ("Frankfurt", "Francfort", "Fráncfort", "Frankfurt")
            }
            ("DE", "Hamburg" | "Hambourg" | "Hamburgo") => {
                ("Hamburg", "Hambourg", "Hamburgo", "Hamburg")
            }
            ("DE", "Berlin" | "Berlín") => ("Berlin", "Berlin", "Berlín", "Berlin"),
            ("DK", "Copenhagen" | "Copenhague" | "Kopenhagen") => {
                ("Copenhagen", "Copenhague", "Copenhague", "Kopenhagen")
            }
            ("ES", "Barcelona" | "Barcelone") => {
                ("Barcelona", "Barcelone", "Barcelona", "Barcelona")
            }
            ("ES", "Seville" | "Séville" | "Sevilla") => {
                ("Seville", "Séville", "Sevilla", "Sevilla")
            }
            ("FR", "Paris" | "París") => ("Paris", "Paris", "París", "Paris"),
            ("FR", "Marseille" | "Marsella") => ("Marseille", "Marseille", "Marsella", "Marseille"),
            ("FR", "Nice" | "Niza" | "Nizza") => ("Nice", "Nice", "Niza", "Nizza"),
            ("FR", "Strasbourg" | "Estrasburgo" | "Straßburg") => {
                ("Strasbourg", "Strasbourg", "Estrasburgo", "Straßburg")
            }
            ("GB", "London" | "Londres") => ("London", "Londres", "Londres", "London"),
            ("GB", "Edinburgh" | "Édimbourg" | "Edimburgo") => {
                ("Edinburgh", "Édimbourg", "Edimburgo", "Edinburgh")
            }
            ("GR", "Athens" | "Athènes" | "Atenas" | "Athen") => {
                ("Athens", "Athènes", "Atenas", "Athen")
            }
            ("IE", "Dublin" | "Dublín") => ("Dublin", "Dublin", "Dublín", "Dublin"),
            ("IS", "Reykjavik" | "Reikiavik" | "Reykjavík") => {
                ("Reykjavik", "Reykjavik", "Reikiavik", "Reykjavík")
            }
            ("IT", "Milan" | "Milán" | "Mailand" | "Milano") => {
                ("Milan", "Milan", "Milán", "Mailand")
            }
            ("IT", "Rome" | "Roma" | "Rom") => ("Rome", "Rome", "Roma", "Rom"),
            ("IT", "Naples" | "Nápoles" | "Neapel") => ("Naples", "Naples", "Nápoles", "Neapel"),
            ("IT", "Venice" | "Venise" | "Venecia" | "Venedig") => {
                ("Venice", "Venise", "Venecia", "Venedig")
            }
            ("JP", "Tokyo" | "Tokio") => ("Tokyo", "Tokyo", "Tokio", "Tokio"),
            ("KR", "Seoul" | "Séoul" | "Seúl") => ("Seoul", "Séoul", "Seúl", "Seoul"),
            ("MX", "Mexico City" | "Mexico" | "Ciudad de México" | "Mexiko-Stadt") => {
                ("Mexico City", "Mexico", "Ciudad de México", "Mexiko-Stadt")
            }
            ("NL", "Amsterdam" | "Ámsterdam") => {
                ("Amsterdam", "Amsterdam", "Ámsterdam", "Amsterdam")
            }
            ("PL", "Warsaw" | "Varsovie" | "Varsovia" | "Warschau" | "Warszawa") => {
                ("Warsaw", "Varsovie", "Varsovia", "Warschau")
            }
            ("PL", "Krakow" | "Cracovie" | "Cracovia" | "Krakau" | "Kraków") => {
                ("Krakow", "Cracovie", "Cracovia", "Krakau")
            }
            ("PT", "Lisbon" | "Lisbonne" | "Lisboa" | "Lissabon") => {
                ("Lisbon", "Lisbonne", "Lisboa", "Lissabon")
            }
            ("RO", "Bucharest" | "Bucarest" | "Bukarest") => {
                ("Bucharest", "Bucarest", "Bucarest", "Bukarest")
            }
            ("RU", "Moscow" | "Moscou" | "Moscú" | "Moskau") => {
                ("Moscow", "Moscou", "Moscú", "Moskau")
            }
            ("SE", "Stockholm" | "Estocolmo") => {
                ("Stockholm", "Stockholm", "Estocolmo", "Stockholm")
            }
            ("SG", "Singapore" | "Singapour" | "Singapur") => {
                ("Singapore", "Singapour", "Singapur", "Singapur")
            }
            ("TR", "Istanbul" | "Estambul") => ("Istanbul", "Istanbul", "Estambul", "Istanbul"),
            ("UA", "Kyiv" | "Kiev" | "Kiew") => ("Kyiv", "Kyiv", "Kiev", "Kiew"),
            ("US", "New York" | "Nueva York") => ("New York", "New York", "Nueva York", "New York"),
            ("US", "Los Angeles" | "Los Ángeles") => {
                ("Los Angeles", "Los Angeles", "Los Ángeles", "Los Angeles")
            }
            ("ZA", "Cape Town" | "Le Cap" | "Ciudad del Cabo" | "Kapstadt") => {
                ("Cape Town", "Le Cap", "Ciudad del Cabo", "Kapstadt")
            }
            _ => return original,
        };
        match self {
            Self::English => names.0,
            Self::French => names.1,
            Self::Spanish => names.2,
            Self::German => names.3,
        }
    }
}

#[test]
fn first_supported_language_wins_across_regions() {
    assert!(Language::preferred(["ja", "fr-CA", "en"]) == Language::French);
    assert!(Language::preferred(["DE_at.UTF-8"]) == Language::German);
    assert!(Language::preferred(["es-MX"]) == Language::Spanish);
    assert!(Language::preferred(["francais", "ja"]) == Language::English);
}
