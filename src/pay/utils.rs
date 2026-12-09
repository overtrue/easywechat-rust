use reqwest::Url;
use serde_json::{json, Value};

use super::{nonce, now, Merchant, PayError, V2Algorithm, V2Fields};

/// Payment invocation signature algorithm. Use RSA for APIv3 prepay IDs.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaySignType {
    #[default]
    Rsa,
    Md5,
    HmacSha256,
}

impl Merchant {
    /// WeixinJSBridge `getBrandWCPayRequest` parameters.
    pub fn bridge_config(
        &self,
        prepay_id: &str,
        app_id: &str,
        algorithm: PaySignType,
    ) -> Result<Value, PayError> {
        self.js_config(prepay_id, app_id, algorithm, "timeStamp")
    }

    fn js_config(
        &self,
        prepay_id: &str,
        app_id: &str,
        algorithm: PaySignType,
        timestamp_field: &str,
    ) -> Result<Value, PayError> {
        invocation_ids(prepay_id, app_id)?;
        let time = now()?.to_string();
        let nonce = nonce()?;
        let package = format!("prepay_id={prepay_id}");
        let (sign_type, signature) = match algorithm {
            PaySignType::Rsa => (
                "RSA",
                self.sign(format!("{app_id}\n{time}\n{nonce}\n{package}\n").as_bytes())?,
            ),
            PaySignType::Md5 | PaySignType::HmacSha256 => {
                let v2 = if algorithm == PaySignType::Md5 {
                    V2Algorithm::Md5
                } else {
                    V2Algorithm::HmacSha256
                };
                let fields = V2Fields::from([
                    ("appId".into(), app_id.into()),
                    ("timeStamp".into(), time.clone()),
                    ("nonceStr".into(), nonce.clone()),
                    ("package".into(), package.clone()),
                    ("signType".into(), v2.wire().into()),
                ]);
                (v2.wire(), self.v2_signature(&fields, v2)?)
            }
        };
        Ok(json!({
            "appId": app_id,
            (timestamp_field): time,
            "nonceStr": nonce,
            "package": package,
            "signType": sign_type,
            "paySign": signature
        }))
    }

    /// JS-SDK `chooseWXPay` uses lowercase `timestamp`, after signing `timeStamp`.
    pub fn sdk_config(
        &self,
        prepay_id: &str,
        app_id: &str,
        algorithm: PaySignType,
    ) -> Result<Value, PayError> {
        self.js_config(prepay_id, app_id, algorithm, "timestamp")
    }

    /// Mini Program `wx.requestPayment` parameters.
    pub fn mini_app_config(
        &self,
        prepay_id: &str,
        app_id: &str,
        algorithm: PaySignType,
    ) -> Result<Value, PayError> {
        self.bridge_config(prepay_id, app_id, algorithm)
    }

    /// Native app SDK parameters. Its fourth signed line is the raw prepay ID;
    /// `partnerid` is the merchant ID string, and `timestamp` is numeric.
    pub fn app_config(&self, prepay_id: &str, app_id: &str) -> Result<Value, PayError> {
        invocation_ids(prepay_id, app_id)?;
        let time = now()?;
        let nonce = nonce()?;
        let signature =
            self.sign(format!("{app_id}\n{time}\n{nonce}\n{prepay_id}\n").as_bytes())?;
        Ok(json!({
            "appid": app_id,
            "partnerid": self.merchant_id(),
            "prepayid": prepay_id,
            "noncestr": nonce,
            "timestamp": time,
            "package": "Sign=WXPay",
            "sign": signature
        }))
    }

    /// Native mode 1: a signed product QR URI, with a single scalar `sign` field.
    pub fn native_product_url(&self, product_id: &str, app_id: &str) -> Result<Url, PayError> {
        invocation_ids(product_id, app_id)?;
        let fields = self.sign_v2(V2Fields::from([
            ("appid".into(), app_id.into()),
            ("mch_id".into(), self.merchant_id().into()),
            ("time_stamp".into(), now()?.to_string()),
            ("product_id".into(), product_id.into()),
        ]))?;
        let mut url = native_url();
        url.query_pairs_mut().extend_pairs(fields);
        Ok(url)
    }

    /// Wrap a scan code URL as one encoded `sr` parameter.
    pub fn native_code_url(code_url: &str) -> Result<Url, PayError> {
        if code_url.is_empty() {
            return Err(PayError::InvalidRequest);
        }
        let mut url = native_url();
        url.query_pairs_mut().append_pair("sr", code_url);
        Ok(url)
    }
}

fn native_url() -> Url {
    Url::parse("weixin://wxpay/bizpayurl").expect("valid literal WeChat scheme URI")
}

fn invocation_ids(id: &str, app_id: &str) -> Result<(), PayError> {
    if [id, app_id]
        .iter()
        .any(|s| s.is_empty() || s.chars().any(char::is_control))
    {
        return Err(PayError::InvalidRequest);
    }
    Ok(())
}
