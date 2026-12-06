use jsonwebtoken::{
    decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_ISSUER: &str = "architecture-microservices-auth";
pub const DEFAULT_AUDIENCE: &str = "tasks-api";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Claims {
    pub sub: String,
    pub iss: String,
    pub aud: String,
    pub exp: usize,
    pub iat: usize,
    pub roles: Vec<String>,
}

impl Claims {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|value| value == role)
    }
}

#[derive(Clone)]
pub struct JwtConfig {
    secret: String,
    pub issuer: String,
    pub audience: String,
}

impl JwtConfig {
    pub fn from_env() -> Result<Self, String> {
        let secret = std::env::var("JWT_SIGNING_SECRET")
            .map_err(|_| "JWT_SIGNING_SECRET must be set".to_owned())?;
        if secret.len() < 32 {
            return Err(
                "JWT_SIGNING_SECRET must contain at least 32 bytes".to_owned(),
            );
        }
        Ok(Self {
            secret,
            issuer: std::env::var("JWT_ISSUER")
                .unwrap_or_else(|_| DEFAULT_ISSUER.to_owned()),
            audience: std::env::var("JWT_AUDIENCE")
                .unwrap_or_else(|_| DEFAULT_AUDIENCE.to_owned()),
        })
    }

    pub fn issue(
        &self,
        subject: &str,
        roles: Vec<String>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = Claims {
            sub: subject.to_owned(),
            iss: self.issuer.clone(),
            aud: self.audience.clone(),
            exp: now + 15 * 60,
            iat: now,
            roles,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(self.secret.as_bytes()),
        )
    }

    pub fn verify(
        &self,
        token: &str,
    ) -> Result<Claims, jsonwebtoken::errors::Error> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&[
            "sub", "iss", "aud", "exp", "iat", "roles",
        ]);
        decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.as_bytes()),
            &validation,
        )
        .map(|data| data.claims)
    }
}

pub fn env_bool(name: &str, default: bool) -> bool {
    std::env::var(name)
        .map(|value| matches!(value.to_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(default)
}

pub fn env_port(name: &str, default: u16) -> Result<u16, String> {
    match std::env::var(name) {
        Ok(value) => parse_port(name, &value),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{name} must be a numeric port between 0 and 65535"
        )),
    }
}

fn parse_port(name: &str, value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .map_err(|_| format!("{name} must be a numeric port between 0 and 65535"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> JwtConfig {
        JwtConfig {
            secret: "a-test-secret-with-at-least-32-bytes".to_owned(),
            issuer: DEFAULT_ISSUER.to_owned(),
            audience: DEFAULT_AUDIENCE.to_owned(),
        }
    }

    #[test]
    fn issued_token_round_trips() {
        let config = config();
        let token = config.issue("ana", vec!["user".to_owned()]).unwrap();
        let claims = config.verify(&token).unwrap();
        assert_eq!(claims.sub, "ana");
        assert!(claims.has_role("user"));
    }

    #[test]
    fn rejects_modified_token() {
        let config = config();
        let token = config.issue("ana", Vec::new()).unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[2] = "invalid-signature";
        assert!(config.verify(&parts.join(".")).is_err());
    }

    #[test]
    fn ports_must_be_valid_unsigned_16_bit_numbers() {
        assert_eq!(parse_port("PORT", "8080").unwrap(), 8080);
        assert_eq!(parse_port("AUTH_PORT", "65535").unwrap(), 65535);
        for value in ["", "8081\r", "http://localhost:8081", "65536", "-1"] {
            assert_eq!(
                parse_port("AUTH_PORT", value).unwrap_err(),
                "AUTH_PORT must be a numeric port between 0 and 65535"
            );
        }
    }
}
