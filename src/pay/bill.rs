use aes::Aes256;
use async_compression::tokio::bufread::GzipDecoder;
use cipher::KeyInit;
use futures_util::future::try_join_all;
use reqwest::{header::HeaderValue, Url};
use serde::Deserialize;
use sm4::Sm4;
use tokio::{
    fs::File,
    io::{self, AsyncSeekExt, AsyncWrite, BufReader},
};

use super::{
    client::{bill_digest, copy_bill, file_reader},
    gcm::open_to_file,
    Pay, PayError,
};

/// Symmetric encryption requested for each downloaded fund-flow bill part.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BillEncryption {
    #[default]
    Aes256Gcm,
    Sm4Gcm,
}

impl BillEncryption {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AEAD_AES_256_GCM",
            Self::Sm4Gcm => "SM4_GCM",
        }
    }
}

/// Defaults to AES-256-GCM and no compression.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EncryptedBillOptions {
    pub encryption: BillEncryption,
    /// Request gzip compression in transit. The writer always receives uncompressed bytes.
    pub gzip: bool,
}

/// Account type for a single sub-merchant's fund-flow bill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FundFlowAccount {
    Basic,
    Operation,
    Fees,
    Deposit,
}

impl FundFlowAccount {
    fn wire_name(self) -> &'static str {
        match self {
            Self::Basic => "BASIC",
            Self::Operation => "OPERATION",
            Self::Fees => "FEES",
            Self::Deposit => "DEPOSIT",
        }
    }
}

#[derive(Deserialize)]
struct BillManifest {
    download_bill_count: usize,
    download_bill_list: Vec<BillPart>,
}

#[derive(Deserialize)]
struct BillPart {
    bill_sequence: usize,
    download_url: String,
    hash_type: String,
    hash_value: String,
    encrypt_key: String,
    nonce: String,
}

impl Pay {
    /// Download the e-commerce platform's aggregate sub-merchant fund-flow bill
    /// for `bill_date` (`YYYY-MM-DD`).
    ///
    /// Verifies the signed manifest, then downloads and stages each encrypted part
    /// concurrently in private temporary files. It writes the uncompressed bill
    /// in sequence order only after every GCM tag and plaintext SHA-1 checks out.
    /// An output I/O error can leave the destination partially written; flushing
    /// and publishing the destination are the caller's responsibility.
    pub async fn v3_ecommerce_bill_to(
        &self,
        bill_date: &str,
        options: EncryptedBillOptions,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), PayError> {
        self.encrypted_bill_to(
            "/v3/ecommerce/bill/fundflowbill",
            vec![("bill_date", bill_date), ("account_type", "ALL")],
            options,
            writer,
        )
        .await
    }

    /// Download one sub-merchant's fund-flow bill for `bill_date` (`YYYY-MM-DD`).
    /// Uses the same verification and staging as [`Self::v3_ecommerce_bill_to`].
    pub async fn v3_sub_merchant_bill_to(
        &self,
        sub_mchid: &str,
        bill_date: &str,
        account: FundFlowAccount,
        options: EncryptedBillOptions,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), PayError> {
        self.encrypted_bill_to(
            "/v3/bill/sub-merchant-fundflowbill",
            vec![
                ("sub_mchid", sub_mchid),
                ("bill_date", bill_date),
                ("account_type", account.wire_name()),
            ],
            options,
            writer,
        )
        .await
    }

    async fn encrypted_bill_to(
        &self,
        endpoint: &str,
        mut query: Vec<(&str, &str)>,
        options: EncryptedBillOptions,
        writer: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), PayError> {
        query.push(("algorithm", options.encryption.wire_name()));
        if options.gzip {
            query.push(("tar_type", "GZIP"));
        }
        let mut manifest: BillManifest = self.get(endpoint, &query).await?;
        let parts = &mut manifest.download_bill_list;
        if parts.is_empty() || parts.len() != manifest.download_bill_count {
            return Err(PayError::InvalidMessage);
        }
        parts.sort_unstable_by_key(|part| part.bill_sequence);
        let work = parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                if part.bill_sequence != index + 1 || !(1..=16).contains(&part.nonce.len()) {
                    return Err(PayError::InvalidMessage);
                }
                let url = self.bill_download_url(&part.download_url)?;
                let digest = bill_digest(&part.hash_type, &part.hash_value)?;
                Ok(self.stage_bill_part(part, url, digest, options))
            })
            .collect::<Result<Vec<_>, PayError>>()?;

        // Download URLs expire five minutes after the application request.
        // try_join_all preserves input order even when downloads finish out of order.
        for mut part in try_join_all(work).await? {
            io::copy(&mut part, writer)
                .await
                .map_err(|_| PayError::FileIo)?;
        }
        Ok(())
    }

    async fn stage_bill_part(
        &self,
        part: &BillPart,
        url: Url,
        expected: [u8; 20],
        options: EncryptedBillOptions,
    ) -> Result<File, PayError> {
        let key = self.merchant().unwrap_bill_key(&part.encrypt_key)?;
        let response = self
            .v3_file_response(url, HeaderValue::from_static("application/json"))
            .await?;
        // This endpoint documents unsigned file responses. Do not fall back to
        // buffering an unexpected signed body: a part can be many gigabytes.
        if response.headers().contains_key("wechatpay-signature") {
            return Err(PayError::InvalidMessage);
        }
        let mut file = temporary_file().await?;
        let reader = file_reader(response);
        let nonce = part.nonce.as_bytes();
        match options.encryption {
            BillEncryption::Aes256Gcm => {
                let cipher = Aes256::new_from_slice(&key).map_err(|_| PayError::Crypto)?;
                open_to_file(cipher, nonce, reader, &mut file).await?;
            }
            BillEncryption::Sm4Gcm => {
                let cipher = Sm4::new_from_slice(&key).map_err(|_| PayError::Crypto)?;
                open_to_file(cipher, nonce, reader, &mut file).await?;
            }
        }
        file.rewind().await.map_err(|_| PayError::FileIo)?;
        if options.gzip {
            let mut decoder = GzipDecoder::new(BufReader::new(file));
            decoder.multiple_members(true);
            let mut plain = temporary_file().await?;
            copy_bill(decoder, &mut plain, expected).await?;
            file = plain;
        } else {
            copy_bill(&mut file, &mut io::sink(), expected).await?;
        }
        file.rewind().await.map_err(|_| PayError::FileIo)?;
        Ok(file)
    }
}

async fn temporary_file() -> Result<File, PayError> {
    tokio::task::spawn_blocking(tempfile::tempfile)
        .await
        .map_err(|_| PayError::FileIo)?
        .map(File::from_std)
        .map_err(|_| PayError::FileIo)
}
