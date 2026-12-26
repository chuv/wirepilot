//! Suggest an installed Discord updater beside a running versioned client.
//! A suggestion is an exact path, never a rule for every Update.exe.
use super::Application;
use std::collections::HashSet;
use std::path::Path;

fn candidate(path: &str) -> Option<String> {
    let (version_dir, exe) = path.rsplit_once('\\')?;
    let (install, version) = version_dir.rsplit_once('\\')?;
    let (_, channel) = install.rsplit_once('\\')?;
    if !matches!(
        channel.to_ascii_lowercase().as_str(),
        "discord" | "discordcanary" | "discordptb"
    ) || !exe.eq_ignore_ascii_case(&format!("{channel}.exe"))
        || !version.get(..4)?.eq_ignore_ascii_case("app-")
        || !version[4..]
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        || !install.as_bytes()[0].is_ascii_alphabetic()
        || !install[1..].starts_with(":\\")
        || install[3..]
            .split('\\')
            .any(|part| part.is_empty() || part.ends_with(['.', ' ']) || part.contains(['/', ':']))
    {
        return None;
    }
    Some(format!(r"{install}\Update.exe"))
}

pub(super) fn include(apps: &mut Vec<Application>) {
    suggest(apps, |path| {
        let path = Path::new(path);
        crate::local::local_path(path) && path.is_file()
    });
}

fn suggest(apps: &mut Vec<Application>, exists: impl Fn(&str) -> bool) {
    let mut seen: HashSet<_> = apps.iter().map(|app| app.path.to_lowercase()).collect();
    for index in 0..apps.len() {
        if let Some(path) = candidate(&apps[index].path)
            && seen.insert(path.to_lowercase())
            && exists(&path)
        {
            apps.push(Application {
                name: "Update.exe".into(),
                path,
                instances: 0,
                parents: Vec::new(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_local_version_layouts_are_candidates() {
        for channel in ["Discord", "DiscordCanary", "DiscordPTB"] {
            let client = format!(r"C:\Demo\{channel}\app-1.0.20\{channel}.exe");
            assert_eq!(
                candidate(&client),
                Some(format!(r"C:\Demo\{channel}\Update.exe"))
            );
        }
        for path in [
            r"\\server\share\Discord\app-1.0\Discord.exe",
            r"C:\Demo\..\Discord\app-1.0\Discord.exe",
            r"C:\Demo\Other\app-1.0\Discord.exe",
            r"C:\Demo\Discord\app-x\Discord.exe",
            r"C:\Demo\Discord\app-1.0\Other.exe",
            r"C:\Demo\Discord\Discord.exe",
        ] {
            assert!(candidate(path).is_none());
        }
    }

    #[test]
    fn missing_or_already_listed_updater_is_not_added() {
        let mut apps = vec![Application {
            name: "Discord.exe".into(),
            path: r"C:\Demo\Discord\app-1.0\Discord.exe".into(),
            instances: 3,
            parents: vec![],
        }];
        suggest(&mut apps, |_| false);
        assert_eq!(apps.len(), 1);
        suggest(&mut apps, |_| true);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[1].path, r"C:\Demo\Discord\Update.exe");
        assert_eq!(apps[1].instances, 0);
        apps[1].path.make_ascii_lowercase();
        suggest(&mut apps, |_| panic!("already listed"));
        assert_eq!(apps.len(), 2);
    }
}
