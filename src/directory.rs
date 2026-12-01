//! Directory integrations: Microsoft Entra ID (Microsoft Graph, app-only) and
//! on-premises Active Directory over LDAP(S).

use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::AppState;

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

// ------------------------------------------------------------------ Entra ID (Graph)

const GRAPH: &str = "https://graph.microsoft.com/v1.0";
const USER_FIELDS: &str = "id,displayName,userPrincipalName,mail,jobTitle,department,officeLocation,accountEnabled,employeeId,createdDateTime";

/// OData string literal escaping for $filter values.
pub fn odata_escape(v: &str) -> String {
    v.replace('\'', "''")
}

async fn graph_token(state: &AppState, cred_id: &str, cred: &Value, phi: bool) -> Result<String> {
    let tenant = s(cred, "tenantId");
    if tenant.is_empty() || tenant.contains('/') {
        bail!("the Entra credential needs a tenant ID");
    }
    crate::healthcare::client_credentials_token(
        state,
        &format!("graph:{cred_id}"),
        &format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"),
        &s(cred, "clientId"),
        &s(cred, "clientSecret"),
        "",
        "https://graph.microsoft.com/.default",
        phi,
    )
    .await
}

pub async fn graph(state: &AppState, cred_id: &str, cred: &Value, method: reqwest::Method, path: &str, body: Option<Value>, phi: bool) -> Result<Value> {
    let token = graph_token(state, cred_id, cred, phi).await?;
    let url = if path.starts_with("https://") { path.to_string() } else { format!("{GRAPH}{path}") };
    if !url.starts_with(GRAPH) {
        bail!("refusing to call {url}");
    }
    let mut rb = state.http_no_redirect.request(method, &url).bearer_auth(token).timeout(Duration::from_secs(30)).header("ConsistencyLevel", "eventual");
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    let resp = crate::outbound::send(state, rb.build()?, phi).await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let v: Value = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::String(text)) };
    if !status.is_success() {
        let msg = v["error"]["message"].as_str().unwrap_or("").to_string();
        bail!("Microsoft Graph HTTP {}: {msg}{}", status.as_u16(), if status.as_u16() == 403 { " (does the app registration have the needed Graph application permission with admin consent?)" } else { "" });
    }
    Ok(v)
}

fn user_path(user: &str) -> Result<String> {
    let u = user.trim();
    if u.is_empty() || u.contains('/') || u.contains('?') || u.contains('#') {
        bail!("give a user id or user principal name");
    }
    Ok(format!("/users/{}", urlencode(u)))
}

fn urlencode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Runs one Entra operation; returns output items.
pub async fn entra(state: &AppState, cred_id: &str, cred: &Value, op: &str, p: &Value, phi: bool) -> Result<Vec<Value>> {
    use reqwest::Method;
    let user = || user_path(&s(p, "user"));
    let group = || -> Result<String> {
        let g = s(p, "group");
        if g.is_empty() || !g.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            bail!("give the group's object ID");
        }
        Ok(g)
    };
    Ok(match op {
        "getUser" => vec![graph(state, cred_id, cred, Method::GET, &format!("{}?$select={USER_FIELDS}", user()?), None, phi).await?],
        "findUsers" => {
            let q = odata_escape(&s(p, "search"));
            let path = format!(
                "/users?$select={USER_FIELDS}&$top=50&$filter={}",
                urlencode(&format!("startswith(displayName,'{q}') or startswith(userPrincipalName,'{q}') or startswith(mail,'{q}')"))
            );
            graph(state, cred_id, cred, Method::GET, &path, None, phi).await?["value"].as_array().cloned().unwrap_or_default()
        }
        "disableUser" | "enableUser" => {
            let enabled = op == "enableUser";
            graph(state, cred_id, cred, Method::PATCH, &user()?, Some(json!({ "accountEnabled": enabled })), phi).await?;
            vec![json!({ "user": s(p, "user"), "accountEnabled": enabled })]
        }
        "revokeSessions" => {
            graph(state, cred_id, cred, Method::POST, &format!("{}/revokeSignInSessions", user()?), None, phi).await?;
            vec![json!({ "user": s(p, "user"), "sessionsRevoked": true })]
        }
        "userGroups" => graph(state, cred_id, cred, Method::GET, &format!("{}/memberOf?$select=id,displayName", user()?), None, phi).await?["value"].as_array().cloned().unwrap_or_default(),
        "addToGroup" => {
            let u = graph(state, cred_id, cred, Method::GET, &format!("{}?$select=id", user()?), None, phi).await?;
            let id = u["id"].as_str().ok_or_else(|| anyhow!("user not found"))?;
            graph(state, cred_id, cred, Method::POST, &format!("/groups/{}/members/$ref", group()?), Some(json!({ "@odata.id": format!("{GRAPH}/directoryObjects/{id}") })), phi).await?;
            vec![json!({ "user": s(p, "user"), "group": s(p, "group"), "added": true })]
        }
        "removeFromGroup" => {
            let u = graph(state, cred_id, cred, Method::GET, &format!("{}?$select=id", user()?), None, phi).await?;
            let id = u["id"].as_str().ok_or_else(|| anyhow!("user not found"))?;
            graph(state, cred_id, cred, Method::DELETE, &format!("/groups/{}/members/{id}/$ref", group()?), None, phi).await?;
            vec![json!({ "user": s(p, "user"), "group": s(p, "group"), "removed": true })]
        }
        "groupMembers" => {
            graph(state, cred_id, cred, Method::GET, &format!("/groups/{}/members?$select=id,displayName,userPrincipalName,mail&$top=999", group()?), None, phi).await?["value"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        }
        other => bail!("unknown Entra operation '{other}'"),
    })
}

// ------------------------------------------------------------------ Active Directory (LDAP)

/// RFC 4515 escaping for values placed in LDAP filters.
pub fn ldap_escape(v: &str) -> String {
    let mut out = String::new();
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\5c"),
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\0' => out.push_str("\\00"),
            c => out.push(c),
        }
    }
    out
}

const AD_ATTRS: &[&str] = &["cn", "displayName", "sAMAccountName", "userPrincipalName", "mail", "title", "department", "memberOf", "userAccountControl", "distinguishedName", "whenCreated", "lastLogonTimestamp", "employeeID"];

async fn ldap_bind(state: &AppState, cred: &Value, phi: bool) -> Result<ldap3::Ldap> {
    let url = s(cred, "url");
    let parsed = reqwest::Url::parse(&url).map_err(|_| anyhow!("the LDAP URL must look like ldaps://dc01.example.org:636"))?;
    if !matches!(parsed.scheme(), "ldaps" | "ldap") {
        bail!("the LDAP URL must start with ldaps:// (or ldap:// with StartTLS)");
    }
    crate::outbound::Policy::load(state).check_host(parsed.host_str().unwrap_or(""), phi)?;
    let mut settings = ldap3::LdapConnSettings::new().set_conn_timeout(Duration::from_secs(15));
    if parsed.scheme() == "ldap" {
        // never send the bind password in clear text
        settings = settings.set_starttls(true);
    }
    let (conn, mut ldap) = ldap3::LdapConnAsync::with_settings(settings, &url).await.map_err(|e| anyhow!("LDAP connect: {e}"))?;
    ldap3::drive!(conn);
    ldap.simple_bind(&s(cred, "bindDn"), &s(cred, "password")).await.map_err(|e| anyhow!("LDAP bind: {e}"))?.success().map_err(|e| anyhow!("LDAP bind failed: {e}"))?;
    Ok(ldap)
}

fn entry_json(e: ldap3::SearchEntry) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("dn".into(), json!(e.dn));
    for (k, v) in e.attrs {
        let val = if k == "memberOf" || v.len() > 1 { json!(v) } else { json!(v.into_iter().next().unwrap_or_default()) };
        m.insert(k, val);
    }
    if let Some(uac) = m.get("userAccountControl").and_then(|v| v.as_str()).and_then(|v| v.parse::<u32>().ok()) {
        m.insert("enabled".into(), json!(uac & 2 == 0));
    }
    Value::Object(m)
}

async fn find_dn(ldap: &mut ldap3::Ldap, base: &str, user: &str) -> Result<(String, u32)> {
    let u = ldap_escape(user.trim());
    let filter = format!("(&(objectCategory=person)(objectClass=user)(|(sAMAccountName={u})(userPrincipalName={u})(mail={u})))");
    let (rs, _) = ldap.search(base, ldap3::Scope::Subtree, &filter, vec!["distinguishedName", "userAccountControl"]).await?.success()?;
    let mut entries = rs.into_iter().map(ldap3::SearchEntry::construct);
    let e = entries.next().ok_or_else(|| anyhow!("no AD user '{user}'"))?;
    if entries.next().is_some() {
        bail!("more than one AD user matches '{user}'");
    }
    let uac = e.attrs.get("userAccountControl").and_then(|v| v.first()).and_then(|v| v.parse().ok()).unwrap_or(512);
    Ok((e.dn, uac))
}

/// Runs one AD operation (credential `ldap` {url, bindDn, password, baseDn}).
pub async fn active_directory(state: &AppState, cred: &Value, op: &str, p: &Value, phi: bool) -> Result<Vec<Value>> {
    use std::collections::HashSet;
    let base = if s(p, "baseDn").is_empty() { s(cred, "baseDn") } else { s(p, "baseDn") };
    if base.is_empty() {
        bail!("set a base DN (in the credential or the node)");
    }
    let mut ldap = ldap_bind(state, cred, phi).await?;
    let user = s(p, "user");
    let out = match op {
        "findUser" => {
            let (dn, _) = find_dn(&mut ldap, &base, &user).await?;
            let (rs, _) = ldap.search(&dn, ldap3::Scope::Base, "(objectClass=*)", AD_ATTRS.to_vec()).await?.success()?;
            rs.into_iter().map(|e| entry_json(ldap3::SearchEntry::construct(e))).collect()
        }
        "search" => {
            // `filter` was resolved with every substituted value LDAP-escaped
            let filter = s(p, "filter");
            if !filter.starts_with('(') {
                bail!("an LDAP filter starts with '(' — e.g. (department=Radiology)");
            }
            let (rs, _) = ldap.with_search_options(ldap3::SearchOptions::new().sizelimit(1000)).search(&base, ldap3::Scope::Subtree, &filter, AD_ATTRS.to_vec()).await?.success()?;
            rs.into_iter().map(|e| entry_json(ldap3::SearchEntry::construct(e))).collect()
        }
        "disableUser" | "enableUser" => {
            let (dn, uac) = find_dn(&mut ldap, &base, &user).await?;
            let new = if op == "disableUser" { uac | 2 } else { uac & !2 };
            ldap.modify(&dn, vec![ldap3::Mod::Replace("userAccountControl".to_string(), HashSet::from([new.to_string()]))]).await?.success()?;
            vec![json!({ "user": user, "dn": dn, "enabled": new & 2 == 0 })]
        }
        "addToGroup" | "removeFromGroup" => {
            let (dn, _) = find_dn(&mut ldap, &base, &user).await?;
            let group = s(p, "groupDn");
            if group.is_empty() {
                bail!("give the group's distinguished name");
            }
            let m = if op == "addToGroup" { ldap3::Mod::Add("member".to_string(), HashSet::from([dn.clone()])) } else { ldap3::Mod::Delete("member".to_string(), HashSet::from([dn.clone()])) };
            ldap.modify(&group, vec![m]).await?.success()?;
            vec![json!({ "user": user, "dn": dn, "group": group, "added": op == "addToGroup" })]
        }
        other => bail!("unknown Active Directory operation '{other}'"),
    };
    let _ = ldap.unbind().await;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(ldap_escape("a*)(uid=*"), "a\\2a\\29\\28uid=\\2a");
        assert_eq!(odata_escape("O'Brien"), "O''Brien");
        assert!(user_path("x/../groups").is_err());
        assert_eq!(user_path("ann@delta.org").unwrap(), "/users/ann@delta.org");
    }
}
