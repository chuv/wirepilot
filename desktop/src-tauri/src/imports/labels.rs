//! Only display metadata. No DNS, geolocation or use of the server field.
use super::Node;

pub(super) fn title(raw: &str) -> Option<String> {
    // Hiddify may use a URL, a domain or a share code as a profile's name.
    // Accept short human names and avoid partially redacting a secret.
    let clean = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let text = clean
        .trim_matches(|c: char| !c.is_alphanumeric() && !c.is_ascii())
        .trim();
    if text.is_empty()
        || text.chars().count() > 42
        || !text.chars().any(char::is_alphabetic)
        || !text
            .chars()
            .all(|c| c.is_alphabetic() || c.is_ascii_digit() || " -()•".contains(c))
        || text.split([' ', '-', '(', ')', '•']).any(|s| {
            let digits = s.chars().filter(char::is_ascii_digit).count();
            s.chars().count() > 18
                || digits > 3
                || (digits > 0 && !s.chars().all(|c| c.is_ascii_digit()))
                || matches!(
                    s.to_lowercase().as_str(),
                    "token"
                        | "key"
                        | "secret"
                        | "password"
                        | "uuid"
                        | "auth"
                        | "api"
                        | "пароль"
                        | "ключ"
                )
        })
    {
        return None;
    }
    Some(text.to_owned())
}

// Only ISO country codes, no arbitrary pairs of letters or emoji.
const ISO: &str = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw";

fn code(s: &str) -> Option<&str> {
    match s {
        "uk" => Some("gb"),
        _ if s.len() == 2 && ISO.split_ascii_whitespace().any(|id| id == s) => Some(s),
        _ => None,
    }
}

fn flag(s: &str) -> Option<String> {
    let mut first = None;
    for c in s.chars() {
        if ('🇦'..='🇿').contains(&c) {
            let letter = char::from(b'a' + (c as u32 - '🇦' as u32) as u8);
            if let Some(head) = first.take() {
                if let Some(id) = code(&format!("{head}{letter}")) {
                    return Some(id.to_owned());
                }
                continue;
            }
            first = Some(letter);
        } else {
            first = None;
        }
    }
    None
}

// Common explicit location names in tags without a flag. Keep this vocabulary
// separate from parsing protocol settings. Unknown names render by index.
const LOCATIONS: &[(&str, &str, &str)] = &[
    (
        "nl",
        "netherlands|нидерланды|holland|голландия",
        "Amsterdam|Амстердам|Rotterdam|Роттердам",
    ),
    (
        "de",
        "germany|германия|deutschland",
        "Frankfurt|Франкфурт|Berlin|Берлин|Munich|Мюнхен|Düsseldorf|Дюссельдорф|Hamburg|Гамбург|Falkenstein|Фалькенштайн|Nuremberg|Нюрнберг",
    ),
    (
        "gb",
        "united kingdom|britain|великобритания|англия",
        "London|Лондон|Manchester|Манчестер",
    ),
    (
        "us",
        "united states|usa|сша",
        "New York|Нью-Йорк|Los Angeles|Лос-Анджелес|Seattle|Сиэтл|Chicago|Чикаго|Miami|Майами|Dallas|Даллас|San Francisco|Сан-Франциско|Atlanta|Атланта|Ashburn|Ашберн|Boston|Бостон|Washington|Вашингтон|New Jersey|Нью-Джерси",
    ),
    ("fi", "finland|финляндия", "Helsinki|Хельсинки"),
    ("pl", "poland|польша", "Warsaw|Варшава"),
    ("fr", "france|франция", "Paris|Париж|Marseille|Марсель"),
    ("se", "sweden|швеция", "Stockholm|Стокгольм"),
    (
        "ch",
        "switzerland|швейцария",
        "Zurich|Zürich|Цюрих|Geneva|Женева",
    ),
    (
        "tr",
        "turkey|türkiye|турция",
        "Istanbul|Стамбул|Ankara|Анкара",
    ),
    (
        "ru",
        "russia|россия",
        "Москва|Moscow|Санкт-Петербург|Saint Petersburg",
    ),
    ("es", "spain|испания", "Madrid|Мадрид|Barcelona|Барселона"),
    ("it", "italy|италия", "Milan|Милан|Rome|Рим"),
    (
        "ca",
        "canada|канада",
        "Toronto|Торонто|Montreal|Монреаль|Vancouver|Ванкувер",
    ),
    ("jp", "japan|япония", "Tokyo|Токио|Osaka|Осака"),
    ("kz", "kazakhstan|казахстан", "Almaty|Алматы|Astana|Астана"),
    ("lv", "latvia|латвия", "Riga|Рига"),
    ("ee", "estonia|эстония", "Tallinn|Таллин|Таллинн"),
    ("lt", "lithuania|литва", "Vilnius|Вильнюс"),
    ("at", "austria|австрия", "Vienna|Вена"),
    ("cz", "czechia|czech republic|чехия", "Prague|Прага"),
    ("be", "belgium|бельгия", "Brussels|Брюссель"),
    ("ro", "romania|румыния", "Bucharest|Бухарест"),
    ("bg", "bulgaria|болгария", "Sofia|София"),
    ("am", "armenia|армения", "Yerevan|Ереван"),
    ("ge", "georgia|грузия", "Tbilisi|Тбилиси"),
    ("il", "israel|израиль", "Tel Aviv|Тель-Авив"),
    ("ae", "uae|оаэ", "Dubai|Дубай"),
    ("sg", "singapore|сингапур", "Singapore|Сингапур"),
    ("hk", "hong kong|гонконг", "Hong Kong|Гонконг"),
    (
        "au",
        "australia|австралия",
        "Sydney|Сидней|Melbourne|Мельбурн",
    ),
    ("br", "brazil|бразилия", "São Paulo|Sao Paulo|Сан-Паулу"),
    ("in", "india|индия", "Mumbai|Мумбаи"),
    ("kr", "south korea|южная корея", "Seoul|Сеул"),
    ("cy", "cyprus|кипр", "Limassol|Лимасол|Nicosia|Никосия"),
    ("md", "moldova|молдова|молдавия", "Chisinau|Кишинёв|Кишинев"),
    ("rs", "serbia|сербия", "Belgrade|Белград"),
    ("hu", "hungary|венгрия", "Budapest|Будапешт"),
    ("pt", "portugal|португалия", "Lisbon|Лиссабон"),
    ("no", "norway|норвегия", "Oslo|Осло"),
    ("dk", "denmark|дания", "Copenhagen|Копенгаген"),
    ("ie", "ireland|ирландия", "Dublin|Дублин"),
    ("gr", "greece|греция", "Athens|Афины"),
    ("tw", "taiwan|тайвань", "Taipei|Тайбэй"),
    ("th", "thailand|таиланд", "Bangkok|Бангкок"),
    ("ua", "ukraine|украина", "Kyiv|Kiev|Киев"),
    ("is", "iceland|исландия", "Reykjavik|Рейкьявик"),
];

fn words(text: &str) -> String {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub(super) fn node(index: usize, tag: &str) -> Node {
    let fallback = || format!("Сервер {}", index + 1);
    let decoded = (tag.len() <= 512 && tag.contains('%'))
        .then(|| percent_encoding::percent_decode_str(tag).decode_utf8().ok())
        .flatten();
    let tag = decoded.as_deref().unwrap_or(tag);
    // ray2sing appends an internal zero-based counter for uniqueness.
    let tag = tag
        .rsplit_once(" § ")
        .filter(|(_, suffix)| !suffix.is_empty() && suffix.bytes().all(|n| n.is_ascii_digit()))
        .map_or(tag, |(label, _)| label);
    let mut country = flag(tag);
    if tag.len() > 512
        || tag.contains(['.', '/', '@', ':', '?', '=', '\\'])
        || tag.chars().any(char::is_control)
    {
        return Node {
            index,
            country,
            label: fallback(),
            vision: false,
            protocol: "",
        };
    }
    let tokens = words(tag);
    let text = format!(" {tokens} ");
    let mut city = None;
    for &(id, names, cities) in LOCATIONS {
        if country.as_deref().is_some_and(|c| c != id) {
            continue;
        }
        let contains = |name: &str| text.contains(&format!(" {} ", words(name)));
        city = cities.split('|').find(|name| contains(name));
        if city.is_some() || names.split('|').any(contains) {
            country = Some(id.to_owned());
            break;
        }
    }
    if country.is_none() {
        // Providers often put the location after the brand, e.g. [NL2].
        // Avoid interpreting WS and SS transport names as Samoa/South Sudan.
        country = tag
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .enumerate()
            .find_map(|(i, part)| {
                let part = part.trim_end_matches(|c: char| c.is_ascii_digit());
                if i != 0 && !part.bytes().all(|b| b.is_ascii_uppercase()) {
                    return None;
                }
                let lower = part.to_ascii_lowercase();
                if matches!(lower.as_str(), "ws" | "ss") {
                    return None;
                }
                code(&lower).map(str::to_owned)
            });
    }
    // Never return arbitrary provider text, even when prefixed with a flag.
    let number = country.as_ref().and_then(|_| {
        tokens.split_whitespace().find_map(|s| {
            let tail = s.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let prefix = &s[..s.len() - tail.len()];
            ((prefix.is_empty() || code(prefix) == country.as_deref())
                && (1..=3).contains(&tail.len())
                && tail.bytes().all(|b| b.is_ascii_digit()))
            .then_some(tail)
        })
    });
    let label = match (city, number) {
        (Some(c), Some(n)) => format!("{c} {n}"),
        (Some(c), None) => c.to_owned(),
        (None, Some(n)) => format!("Сервер {n}"),
        _ => fallback(),
    };
    Node {
        index,
        country,
        label,
        vision: false,
        protocol: "",
    }
}
