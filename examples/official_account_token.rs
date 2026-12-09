use easywechat_rust::official_account::OfficialAccount;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let account = OfficialAccount::new(
        std::env::var("WECHAT_APP_ID")?,
        std::env::var("WECHAT_APP_SECRET")?,
    )?;
    let token = account.stable_access_token().await?;
    println!(
        "Token received; expires in {} seconds",
        token.expires_in().as_secs()
    );
    Ok(())
}
