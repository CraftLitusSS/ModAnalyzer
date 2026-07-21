use reqwest;
use serde::Deserialize;
use std::time::Duration;

#[derive(Debug)]
pub struct ModInfo {
    pub name: String,
    pub slug: String,
    pub is_modrinth_whitelisted: bool,
}

#[derive(Deserialize)]
struct ModrinthVersion {
    project_id: String,
}

#[derive(Deserialize)]
struct ModrinthProject {
    title: String,
    slug: String,
}

#[derive(Deserialize)]
struct MegabaseResponse {
    error: bool,
    data: Option<MegabaseData>,
}

#[derive(Deserialize)]
struct MegabaseData {
    name: String,
}

pub async fn query_modrinth(hash: &str) -> Option<ModInfo> {
    let url = format!("https://api.modrinth.com/v2/version_file/{}", hash);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
        
    let res = client.get(&url).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    
    let version: ModrinthVersion = res.json().await.ok()?;
    
    let proj_url = format!("https://api.modrinth.com/v2/project/{}", version.project_id);
    let proj_res = client.get(&proj_url).send().await.ok()?;
    if !proj_res.status().is_success() {
        return None;
    }
    
    let project: ModrinthProject = proj_res.json().await.ok()?;
    let slug_lower = project.slug.to_lowercase();
    let is_whitelisted = ["viafabricplus", "viafabricversion"].contains(&slug_lower.as_str());
    
    Some(ModInfo {
        name: project.title,
        slug: project.slug,
        is_modrinth_whitelisted: is_whitelisted,
    })
}

pub async fn query_megabase(hash: &str) -> Option<ModInfo> {
    let url = format!("https://megabase.vercel.app/api/query?hash={}", hash);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
        
    let res = client.get(&url).send().await.ok()?;
    if !res.status().is_success() {
        return None;
    }
    
    let resp: MegabaseResponse = res.json().await.ok()?;
    if !resp.error {
        if let Some(data) = resp.data {
            return Some(ModInfo {
                name: data.name,
                slug: String::new(),
                is_modrinth_whitelisted: false,
            });
        }
    }
    
    None
}
