//! Who an address is registered to, from `/usr/bin/whois`. Only ever run because the user
//! clicked the button: it sends the address to the registries' WHOIS servers.

use std::net::IpAddr;
use std::process::{Command, Stdio};

/// What whois said that answers "who owns this address?": (label, value) in the order found.
pub type Owner = Vec<(&'static str, String)>;

/// Slow (seconds): call off the UI thread.
pub fn run(addr: IpAddr) -> Result<Owner, String> {
    let out = Command::new("/usr/bin/whois")
        .arg(addr.to_string())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| format!("whois could not be run: {e}"))?;
    let owner = extract(&String::from_utf8_lossy(&out.stdout));
    if owner.is_empty() {
        Err("whois did not say who owns it".to_string())
    } else {
        Ok(owner)
    }
}

/// The organisation, network name, range and country lines of a whois answer. macOS's
/// whois asks IANA first and then the registry IANA refers to, printing "# whois.server"
/// before each further answer: only the last answer, the most specific, is read.
pub fn extract(text: &str) -> Owner {
    const PER_LABEL: usize = 3;
    let mut lines: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.starts_with("# whois.") {
            lines.clear();
        } else {
            lines.push(line);
        }
    }
    let mut owner: Owner = Vec::new();
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let label = match key.trim().to_lowercase().as_str() {
            "orgname" | "org-name" | "organization" | "organisation" | "owner" | "custname" => {
                "Organisation"
            }
            "netname" => "Network",
            "descr" => "Description",
            "netrange" | "inetnum" | "inet6num" | "cidr" => "Range",
            "country" => "Country",
            _ => continue,
        };
        let have = owner.iter().filter(|(l, _)| *l == label).count();
        // RIPE's "organisation:" line holds the id of the object, not a name.
        if !value.is_empty()
            && !(label == "Organisation" && value.starts_with("ORG-"))
            && have < PER_LABEL
            && !owner.iter().any(|(l, v)| *l == label && v == value)
        {
            owner.push((label, value.to_string()));
        }
    }
    owner
}

#[cfg(test)]
mod tests {
    use super::*;

    const RIPE: &str = "\
% IANA WHOIS server
% for more information on IANA, visit http://www.iana.org

refer:        whois.ripe.net

inetnum:      192.0.0.0 - 192.255.255.255
organisation: Administered by a registry
status:       LEGACY

# whois.ripe.net

% This is the RIPE Database query service.

inetnum:        192.0.2.0 - 192.0.2.255
netname:        EXAMPLE-NET
descr:          Example Hosting B.V.
country:        NL
org:            ORG-EX1-RIPE
admin-c:        EX1-RIPE
status:         ASSIGNED PA

organisation:   ORG-EX1-RIPE
org-name:       Example Hosting B.V.
country:        NL
address:        1 Example Street

route:          192.0.2.0/24
descr:          Example route
origin:         AS64500
";

    const ARIN: &str = "\
% IANA WHOIS server
refer:        whois.arin.net
organisation: Some Registry

# whois.arin.net

NetRange:       198.51.100.0 - 198.51.100.255
CIDR:           198.51.100.0/24
NetName:        EXAMPLE-2
Organization:   Example Cloud, Inc. (EXAMP-1)

OrgName:        Example Cloud, Inc.
OrgId:          EXAMP-1
Country:        US
Comment:
";

    #[test]
    fn a_ripe_answer() {
        assert_eq!(
            extract(RIPE),
            [
                ("Range", "192.0.2.0 - 192.0.2.255".to_string()),
                ("Network", "EXAMPLE-NET".to_string()),
                ("Description", "Example Hosting B.V.".to_string()),
                ("Country", "NL".to_string()),
                ("Organisation", "Example Hosting B.V.".to_string()),
                ("Description", "Example route".to_string()),
            ]
        );
    }

    #[test]
    fn an_arin_answer() {
        assert_eq!(
            extract(ARIN),
            [
                ("Range", "198.51.100.0 - 198.51.100.255".to_string()),
                ("Range", "198.51.100.0/24".to_string()),
                ("Network", "EXAMPLE-2".to_string()),
                ("Organisation", "Example Cloud, Inc. (EXAMP-1)".to_string()),
                ("Organisation", "Example Cloud, Inc.".to_string()),
                ("Country", "US".to_string()),
            ]
        );
    }

    #[test]
    fn only_the_registry_iana_refers_to_is_read() {
        assert!(extract(RIPE).iter().all(|(_, v)| !v.contains("registry")));
        // No referral: the one answer is the answer.
        assert_eq!(
            extract("netname: ONLY-NET\ncountry: SE\n"),
            [
                ("Network", "ONLY-NET".to_string()),
                ("Country", "SE".to_string())
            ]
        );
    }

    #[test]
    fn nothing_useful_is_nothing() {
        assert!(extract("").is_empty());
        assert!(extract("% No match found\nwhois: connect(): timed out\n").is_empty());
    }
}
