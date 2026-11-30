//! Moderation rule rubric and sensitivity threshold definitions.

use crate::classifier::Verdict;
use crate::dogpile::StormDefensePolicy;
use crate::error::SkybouncerError;
use crate::types::default_true;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// Maximum character length permitted for a moderation rule rubric prompt.
///
/// Enforced across API, DM bot, sovereign PDS config, and classifier interpolation boundaries
/// to prevent context-window exhaustion and prompt-injection flooding.
pub const MAX_RUBRIC_PROMPT_CHARS: usize = 2000;

/// Sensitivity level determining confidence thresholds for automated list actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Sensitivity {
    /// High precision, low false-positive rate. Flags when confidence >= 0.90.
    Low,
    /// Balanced default. Flags when confidence >= 0.75.
    #[default]
    Medium,
    /// High recall, aggressive filtering. Flags when confidence >= 0.60.
    High,
}

impl Serialize for Sensitivity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Sensitivity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

impl Sensitivity {
    /// Returns the minimum confidence threshold required to confirm a violation.
    #[must_use]
    pub const fn threshold(&self) -> f64 {
        match self {
            Self::Low => 0.90,
            Self::Medium => 0.75,
            Self::High => 0.60,
        }
    }

    /// Returns the static string representation of this sensitivity level.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Returns the sensitivity level tightened by one notch (`Low -> Medium`, `Medium -> High`,
    /// `High -> High`), used when Storm Mode auto-tightening is active.
    #[must_use]
    pub const fn tightened(self) -> Self {
        match self {
            Self::Low => Self::Medium,
            Self::Medium | Self::High => Self::High,
        }
    }
}

impl fmt::Display for Sensitivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl FromStr for Sensitivity {
    type Err = SkybouncerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" | "med" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => Err(SkybouncerError::Config(format!(
                "Invalid sensitivity level '{other}'; expected 'low', 'medium', or 'high'"
            ))),
        }
    }
}

/// Parses a persisted sensitivity string, defaulting to [`Sensitivity::Medium`] when
/// the value is absent or unrecognized (legacy database compatibility).
#[must_use]
pub fn sensitivity_from_db(value: Option<&str>) -> Sensitivity {
    value
        .and_then(|s| s.parse::<Sensitivity>().ok())
        .unwrap_or(Sensitivity::Medium)
}

/// Configurable duration for moderation list entries (permanent vs temporary timeout).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum BounceDuration {
    /// Permanent moderation list entry (no expiration).
    #[default]
    Permanent,
    /// 24-hour temporary timeout.
    Cooldown24h,
    /// 7-day temporary timeout.
    Timeout7d,
    /// 30-day temporary timeout.
    Timeout30d,
    /// Custom duration in seconds.
    Custom(u64),
}

impl Serialize for BounceDuration {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Permanent => serializer.serialize_str("permanent"),
            Self::Cooldown24h => serializer.serialize_str("cooldown24h"),
            Self::Timeout7d => serializer.serialize_str("timeout7d"),
            Self::Timeout30d => serializer.serialize_str("timeout30d"),
            Self::Custom(secs) => {
                use serde::ser::SerializeMap;
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("custom", secs)?;
                map.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for BounceDuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct BounceDurationVisitor;

        impl<'de> serde::de::Visitor<'de> for BounceDurationVisitor {
            type Value = BounceDuration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(
                    "a bounce duration string (e.g. 'permanent', '24h', '7d', '30d') or numeric seconds",
                )
            }

            fn visit_str<E>(self, value: &str) -> Result<BounceDuration, E>
            where
                E: serde::de::Error,
            {
                value
                    .parse::<BounceDuration>()
                    .map_err(serde::de::Error::custom)
            }

            fn visit_u64<E>(self, value: u64) -> Result<BounceDuration, E>
            where
                E: serde::de::Error,
            {
                match value {
                    0 => Ok(BounceDuration::Permanent),
                    86_400 => Ok(BounceDuration::Cooldown24h),
                    604_800 => Ok(BounceDuration::Timeout7d),
                    2_592_000 => Ok(BounceDuration::Timeout30d),
                    secs => Ok(BounceDuration::Custom(secs)),
                }
            }

            fn visit_i64<E>(self, value: i64) -> Result<BounceDuration, E>
            where
                E: serde::de::Error,
            {
                if value <= 0 {
                    Ok(BounceDuration::Permanent)
                } else {
                    let u = u64::try_from(value).map_err(serde::de::Error::custom)?;
                    self.visit_u64(u)
                }
            }

            fn visit_map<M>(self, mut map: M) -> Result<BounceDuration, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                if let Some(key) = map.next_key::<String>()? {
                    if key.eq_ignore_ascii_case("custom") {
                        let val = map.next_value::<u64>()?;
                        return if val == 0 {
                            Ok(BounceDuration::Permanent)
                        } else {
                            Ok(BounceDuration::Custom(val))
                        };
                    }
                }
                Err(serde::de::Error::custom(
                    "expected object with 'custom' field",
                ))
            }
        }

        deserializer.deserialize_any(BounceDurationVisitor)
    }
}

impl BounceDuration {
    /// Returns the canonical machine-readable string representation.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Permanent => "permanent",
            Self::Cooldown24h => "cooldown24h",
            Self::Timeout7d => "timeout7d",
            Self::Timeout30d => "timeout30d",
            Self::Custom(_) => "custom",
        }
    }

    /// Formats the duration as a string suitable for database storage.
    #[must_use]
    pub fn to_db_string(&self) -> String {
        match self {
            Self::Permanent => "permanent".to_string(),
            Self::Cooldown24h => "cooldown24h".to_string(),
            Self::Timeout7d => "timeout7d".to_string(),
            Self::Timeout30d => "timeout30d".to_string(),
            Self::Custom(secs) => secs.to_string(),
        }
    }

    /// Returns the timeout duration as a [`Duration`], or `None` if permanent.
    #[must_use]
    pub fn to_duration(&self) -> Option<Duration> {
        match self {
            Self::Permanent => None,
            Self::Cooldown24h => Some(Duration::from_secs(86_400)),
            Self::Timeout7d => Some(Duration::from_secs(7 * 86_400)),
            Self::Timeout30d => Some(Duration::from_secs(30 * 86_400)),
            Self::Custom(secs) => Some(Duration::from_secs(*secs)),
        }
    }

    /// Computes the expiration microsecond timestamp relative to `now_us`.
    #[must_use]
    pub fn expires_at_us(&self, now_us: u64) -> Option<u64> {
        let dur = self.to_duration()?;
        let dur_us = u64::try_from(dur.as_micros()).unwrap_or(u64::MAX);
        Some(now_us.saturating_add(dur_us))
    }

    /// Returns a human-readable display label.
    #[must_use]
    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Permanent => "Permanent",
            Self::Cooldown24h => "24-Hour Cooldown",
            Self::Timeout7d => "7-Day Timeout",
            Self::Timeout30d => "30-Day Timeout",
            Self::Custom(_) => "Custom",
        }
    }
}

impl FromStr for BounceDuration {
    type Err = SkybouncerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_lowercase();
        match normalized.as_str() {
            "permanent" | "perm" | "none" | "forever" | "0" => Ok(Self::Permanent),
            "cooldown24h" | "cooldown_24h" | "24h" | "24-hour" | "24_hours" | "1d" | "day" => {
                Ok(Self::Cooldown24h)
            }
            "timeout7d" | "timeout_7d" | "7d" | "7-day" | "7_days" | "1w" | "week" => {
                Ok(Self::Timeout7d)
            }
            "timeout30d" | "timeout_30d" | "30d" | "30-day" | "30_days" | "1m" | "month" => {
                Ok(Self::Timeout30d)
            }
            _ => {
                let secs_str = normalized
                    .strip_suffix('s')
                    .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                    .unwrap_or(&normalized);
                if let Ok(secs) = secs_str.parse::<u64>() {
                    match secs {
                        0 => Ok(Self::Permanent),
                        86_400 => Ok(Self::Cooldown24h),
                        604_800 => Ok(Self::Timeout7d),
                        2_592_000 => Ok(Self::Timeout30d),
                        _ => Ok(Self::Custom(secs)),
                    }
                } else {
                    Err(SkybouncerError::Config(format!(
                        "Unknown bounce duration: `{s}`. Valid values: permanent, 24h, 7d, 30d, or seconds."
                    )))
                }
            }
        }
    }
}

impl fmt::Display for BounceDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_label())
    }
}

/// Parses a persisted bounce-duration string, defaulting to [`BounceDuration::default`]
/// when the value is absent or unrecognized.
#[must_use]
pub fn bounce_duration_from_db(value: Option<&str>) -> BounceDuration {
    value
        .and_then(|s| s.parse::<BounceDuration>().ok())
        .unwrap_or_default()
}

/// Configured house rules and sensitivity rubric for moderation evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleRubric {
    /// Natural language moderation prompt or policy instructions.
    pub prompt: String,
    /// Operating sensitivity level governing confidence thresholds.
    pub sensitivity: Sensitivity,
    /// Configurable bounce duration / timeout for violations (defaults to Permanent).
    #[serde(default)]
    pub bounce_duration: BounceDuration,
    /// Whether accounts that follow the protected user bypass moderation evaluation.
    ///
    /// Defaults to `true` so that incoming followers inherit the same zero-cost trust
    /// as accounts the protected user follows.
    #[serde(default = "default_true")]
    pub bypass_incoming_followers: bool,
    /// Per-tenant active Storm Mode defense policy (sensitivity tightening and opt-in shields).
    #[serde(default)]
    pub storm_defense: StormDefensePolicy,
}

impl RuleRubric {
    /// Creates a new rubric with the given prompt and sensitivity level.
    #[must_use]
    pub fn new(prompt: impl Into<String>, sensitivity: Sensitivity) -> Self {
        Self {
            prompt: prompt.into(),
            sensitivity,
            bounce_duration: BounceDuration::Permanent,
            bypass_incoming_followers: true,
            storm_defense: StormDefensePolicy::default(),
        }
    }

    /// Creates a new rubric with the given prompt and default sensitivity ([`Sensitivity::Medium`]).
    #[must_use]
    pub fn with_default_sensitivity(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            sensitivity: Sensitivity::default(),
            bounce_duration: BounceDuration::Permanent,
            bypass_incoming_followers: true,
            storm_defense: StormDefensePolicy::default(),
        }
    }

    /// Sets the bounce duration / timeout.
    #[must_use]
    pub fn with_bounce_duration(mut self, bounce_duration: BounceDuration) -> Self {
        self.bounce_duration = bounce_duration;
        self
    }

    /// Sets whether accounts following the protected user bypass moderation evaluation.
    #[must_use]
    pub fn with_bypass_incoming_followers(mut self, bypass: bool) -> Self {
        self.bypass_incoming_followers = bypass;
        self
    }

    /// Sets the active Storm Mode defense policy for this rubric.
    #[must_use]
    pub fn with_storm_defense(mut self, storm_defense: StormDefensePolicy) -> Self {
        self.storm_defense = storm_defense;
        self
    }

    /// Evaluates whether a raw confidence score meets or exceeds the actionable threshold.
    #[must_use]
    pub fn is_actionable(&self, confidence: f64) -> bool {
        if confidence.is_nan() {
            return false;
        }
        confidence >= self.sensitivity.threshold()
    }

    /// Evaluates whether a candidate violation meets or exceeds the actionable sensitivity threshold.
    #[must_use]
    pub fn meets_threshold(
        &self,
        _category: &crate::classifier::ViolationCategory,
        confidence: f64,
    ) -> bool {
        self.is_actionable(confidence)
    }

    /// Applies the rubric's sensitivity threshold to a [`Verdict`].
    ///
    /// If the verdict is a [`Verdict::Violation`] but its confidence falls below the
    /// rubric's threshold, it is downgraded to [`Verdict::Permitted`] with an explanatory reason.
    #[must_use]
    pub fn evaluate_verdict(&self, verdict: Verdict) -> Verdict {
        match verdict {
            Verdict::Violation {
                category,
                confidence,
                reason,
            } => {
                if self.is_actionable(confidence) {
                    Verdict::Violation {
                        category,
                        confidence,
                        reason,
                    }
                } else {
                    Verdict::permitted_with_confidence(
                        format!(
                            "Confidence {confidence:.2} is below the {} sensitivity threshold ({:.2}): {reason}",
                            self.sensitivity,
                            self.sensitivity.threshold()
                        ),
                        confidence,
                    )
                }
            }
            permitted @ Verdict::Permitted { .. } => permitted,
        }
    }

    /// Parses a rubric from a raw configuration or prompt string, defaulting unset
    /// fields (`sensitivity`, `bounce_duration`, `bypass_incoming_followers`) to
    /// [`RuleRubric::default`].
    ///
    /// Supports optional directives (e.g. `sensitivity: high\n<prompt>`,
    /// `[duration: 24h]`, or `bypass_followers: false`).
    ///
    /// # Errors
    ///
    /// Returns [`SkybouncerError::Config`] if a directive value is invalid or the prompt is empty.
    pub fn parse(raw: &str) -> Result<Self, SkybouncerError> {
        Self::default().parse_updating(raw)
    }

    /// Parses a prompt string while preserving `self`'s existing `sensitivity`,
    /// `bounce_duration`, and `bypass_incoming_followers` settings unless explicitly
    /// overridden by directives in `raw`.
    ///
    /// # Errors
    ///
    /// Returns [`SkybouncerError::Config`] if a directive value is invalid or the prompt is empty.
    pub fn parse_updating(&self, raw: &str) -> Result<Self, SkybouncerError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(SkybouncerError::Config(
                "Rule rubric prompt cannot be empty".to_string(),
            ));
        }

        let mut sensitivity = self.sensitivity;
        let mut bounce_duration = self.bounce_duration;
        let mut bypass_incoming_followers = self.bypass_incoming_followers;
        let mut prompt_lines = Vec::new();

        for line in trimmed.lines() {
            let line_trimmed = line.trim();
            let mut remaining = line_trimmed;
            let mut matched_bracketed = false;

            while let Some(stripped_end) = remaining.strip_suffix(']') {
                let Some(idx) = stripped_end.rfind('[') else {
                    break;
                };
                let inner = stripped_end[idx + 1..].trim();
                if parse_directive_token(
                    inner,
                    &mut sensitivity,
                    &mut bounce_duration,
                    &mut bypass_incoming_followers,
                )? {
                    remaining = remaining[..idx].trim();
                    matched_bracketed = true;
                } else {
                    break;
                }
            }

            if matched_bracketed {
                if !remaining.is_empty()
                    && !parse_directive_token(
                        remaining,
                        &mut sensitivity,
                        &mut bounce_duration,
                        &mut bypass_incoming_followers,
                    )?
                {
                    prompt_lines.push(remaining);
                }
            } else if !parse_directive_token(
                line_trimmed,
                &mut sensitivity,
                &mut bounce_duration,
                &mut bypass_incoming_followers,
            )? {
                prompt_lines.push(line);
            }
        }

        let prompt = prompt_lines.join("\n").trim().to_string();
        if prompt.is_empty() {
            return Err(SkybouncerError::Config(
                "Rule rubric prompt cannot be empty after stripping sensitivity directive"
                    .to_string(),
            ));
        }
        if prompt.chars().count() > MAX_RUBRIC_PROMPT_CHARS {
            return Err(SkybouncerError::Config(format!(
                "Rule rubric prompt exceeds maximum length of {MAX_RUBRIC_PROMPT_CHARS} characters"
            )));
        }

        Ok(Self {
            prompt,
            sensitivity,
            bounce_duration,
            bypass_incoming_followers,
            storm_defense: self.storm_defense,
        })
    }
}

fn parse_directive_token(
    directive: &str,
    sensitivity: &mut Sensitivity,
    bounce_duration: &mut BounceDuration,
    bypass_incoming_followers: &mut bool,
) -> Result<bool, SkybouncerError> {
    if let Some(rest) = directive.strip_prefix("sensitivity:") {
        *sensitivity = rest.trim().parse::<Sensitivity>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("sensitivity =") {
        *sensitivity = rest.trim().trim_matches('"').parse::<Sensitivity>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("duration:") {
        *bounce_duration = rest.trim().parse::<BounceDuration>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("duration =") {
        *bounce_duration = rest.trim().trim_matches('"').parse::<BounceDuration>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("timeout:") {
        *bounce_duration = rest.trim().parse::<BounceDuration>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("timeout =") {
        *bounce_duration = rest.trim().trim_matches('"').parse::<BounceDuration>()?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("bypass_followers:") {
        let flag = rest.trim();
        *bypass_incoming_followers = flag.parse::<bool>().map_err(|_| {
            SkybouncerError::Config(format!(
                "Invalid bypass_followers value '{flag}'; expected true or false"
            ))
        })?;
        Ok(true)
    } else if let Some(rest) = directive.strip_prefix("bypass_followers =") {
        let flag = rest.trim().trim_matches('"');
        *bypass_incoming_followers = flag.parse::<bool>().map_err(|_| {
            SkybouncerError::Config(format!(
                "Invalid bypass_followers value '{flag}'; expected true or false"
            ))
        })?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Legacy default moderation house rules prior to v0.2.25, retained so unmodified
/// persisted tenant defaults can be migrated idempotently on startup.
pub const LEGACY_DEFAULT_RUBRIC_PROMPT: &str =
    "Block crypto airdrop spam, scam bots, phishing, targeted harassment, and bad-faith sea-lioning.";

/// Legacy default moderation house rules from v0.2.25 through v0.2.33, retained so
/// unmodified persisted tenant defaults can be migrated idempotently on startup.
pub const LEGACY_DEFAULT_RUBRIC_PROMPT_V0_2_25: &str = "Block crypto/airdrop scams, scam bots, phishing, unsolicited promotional spam, personal attacks/insults/name-calling/slurs/threats aimed at the protected user, and relentless bad-faith sea-lioning aimed at the protected user. Permit non-targeted profanity, sarcasm, blunt disagreement, heated political debate, quoting the protected user to argue with someone else, and hostility directed at third parties, unrelated public figures, politicians, groups, or other commenters.";

/// Default moderation house rules for newly enrolled accounts and fallback configuration.
///
/// Explicitly scopes harassment and sea-lioning to abuse directed at the protected user
/// (including quote-posts demeaning the protected user via supporter or group labels),
/// while carving out constructive critique, non-targeted profanity, sarcasm, blunt
/// disagreement, and arguments or hostility directed at other commenters or third parties.
pub const DEFAULT_RUBRIC_PROMPT: &str = "Block crypto/airdrop scams, scam bots, phishing, unsolicited promotional spam, personal attacks/insults/name-calling/slurs/threats aimed at the protected user (including quote-posts demeaning the protected user via supporter or group labels), and relentless bad-faith sea-lioning aimed at the protected user. Permit constructive critique, non-targeted profanity, sarcasm, blunt disagreement, and arguments or hostility directed at other commenters or third parties.";

/// Legacy built-in `"balanced"` preset prompt prior to v0.2.32 (unscoped interpersonal clause).
pub const LEGACY_PRESET_BALANCED_PROMPT: &str =
    "Filter blatant spam, automated bot promotions, crypto/NFT shilling, unwanted commercial links, and direct harassment or personal attacks. Allow constructive critique, benign banter, and standard disagreements.";

/// Built-in `"balanced"` preset prompt scoping harassment and personal attacks to the protected user.
pub const PRESET_BALANCED_PROMPT: &str =
    "Filter blatant spam, automated bot promotions, crypto/NFT shilling, unwanted commercial links, and direct harassment or personal attacks aimed at the protected user. Allow constructive critique, benign banter, standard disagreements, and arguments or hostility directed at other commenters or third parties.";

/// Built-in `"anti_crypto"` preset prompt aggressively filtering token, wallet, and bot promotions.
pub const PRESET_ANTI_CRYPTO_PROMPT: &str =
    "Aggressively filter all cryptocurrency, token, airdrop, memecoin, pump-and-dump, web3 wallet, NFT promotions, unsolicited WhatsApp/Telegram investment invitations, and high-frequency automated bot links.";

/// Legacy built-in `"anti_hostility"` preset prompt prior to v0.2.32 (`"directed at users"`).
pub const LEGACY_PRESET_ANTI_HOSTILITY_PROMPT: &str =
    "Strictly filter hostile language, targeted harassment, abusive insults, slurs, doxxing threats, demeaning personal attacks, and aggressive intimidation directed at users.";

/// Built-in `"anti_hostility"` preset prompt scoping hostility and personal attacks to the protected user.
pub const PRESET_ANTI_HOSTILITY_PROMPT: &str =
    "Strictly filter hostile language, targeted harassment, abusive insults, slurs, doxxing threats, demeaning personal attacks, and aggressive intimidation directed at the protected user (not hostility aimed at other commenters, public figures, or third parties).";

/// Legacy built-in `"anti_ragebait"` preset prompt prior to v0.2.32 (unscoped conflict clause).
pub const LEGACY_PRESET_ANTI_RAGEBAIT_PROMPT: &str =
    "Filter bad-faith sealioning, deceptive ragebait, troll provocations intended to incite conflict, and bad-faith harassment campaigns.";

/// Built-in `"anti_ragebait"` preset prompt scoping sea-lioning and ragebait to the protected user.
pub const PRESET_ANTI_RAGEBAIT_PROMPT: &str =
    "Filter bad-faith sea-lioning, deceptive ragebait, troll provocations, and bad-faith harassment aimed at the protected user, while permitting debates or arguments between other commenters.";

/// Canonical `(legacy_prompt, upgraded_prompt)` mapping for idempotent startup migrations
/// across both SQLite tenant records and sovereign ATProto PDS configurations.
pub const LEGACY_PROMPT_UPGRADES: &[(&str, &str)] = &[
    (LEGACY_DEFAULT_RUBRIC_PROMPT, DEFAULT_RUBRIC_PROMPT),
    (LEGACY_DEFAULT_RUBRIC_PROMPT_V0_2_25, DEFAULT_RUBRIC_PROMPT),
    (LEGACY_PRESET_BALANCED_PROMPT, PRESET_BALANCED_PROMPT),
    (
        LEGACY_PRESET_ANTI_HOSTILITY_PROMPT,
        PRESET_ANTI_HOSTILITY_PROMPT,
    ),
    (
        LEGACY_PRESET_ANTI_RAGEBAIT_PROMPT,
        PRESET_ANTI_RAGEBAIT_PROMPT,
    ),
];

/// Returns the target-scoped replacement prompt when `prompt` matches an unmodified legacy
/// default or built-in preset string, or `None` when `prompt` is already current or custom.
#[must_use]
pub fn upgrade_legacy_prompt_str(prompt: &str) -> Option<&'static str> {
    let trimmed = prompt.trim();
    for &(legacy, upgraded) in LEGACY_PROMPT_UPGRADES {
        if trimmed == legacy {
            return Some(upgraded);
        }
    }
    None
}

impl RuleRubric {
    /// Upgrades `self.prompt` in place when it matches an unmodified legacy default or
    /// built-in preset string, returning `true` if the prompt was upgraded.
    pub fn upgrade_legacy_prompt(&mut self) -> bool {
        if let Some(upgraded) = upgrade_legacy_prompt_str(&self.prompt) {
            self.prompt = upgraded.to_string();
            true
        } else {
            false
        }
    }
}

impl Default for RuleRubric {
    fn default() -> Self {
        Self {
            prompt: DEFAULT_RUBRIC_PROMPT.to_string(),
            sensitivity: Sensitivity::Medium,
            bounce_duration: BounceDuration::Permanent,
            bypass_incoming_followers: true,
            storm_defense: StormDefensePolicy::default(),
        }
    }
}

impl FromStr for RuleRubric {
    type Err = SkybouncerError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]
mod tests {
    use super::*;

    #[test]
    fn test_bounce_duration_serde_flexibility() {
        // Test parsing various strings
        let d1: BounceDuration = serde_json::from_str("\"24h\"").unwrap();
        assert_eq!(d1, BounceDuration::Cooldown24h);

        let d2: BounceDuration = serde_json::from_str("\"cooldown24h\"").unwrap();
        assert_eq!(d2, BounceDuration::Cooldown24h);

        let d3: BounceDuration = serde_json::from_str("\"7d\"").unwrap();
        assert_eq!(d3, BounceDuration::Timeout7d);

        let d4: BounceDuration = serde_json::from_str("\"timeout7d\"").unwrap();
        assert_eq!(d4, BounceDuration::Timeout7d);

        let d5: BounceDuration = serde_json::from_str("\"30d\"").unwrap();
        assert_eq!(d5, BounceDuration::Timeout30d);

        let d6: BounceDuration = serde_json::from_str("\"timeout30d\"").unwrap();
        assert_eq!(d6, BounceDuration::Timeout30d);

        let d7: BounceDuration = serde_json::from_str("\"permanent\"").unwrap();
        assert_eq!(d7, BounceDuration::Permanent);

        let d8: BounceDuration = serde_json::from_str("\"perm\"").unwrap();
        assert_eq!(d8, BounceDuration::Permanent);

        // Test numbers
        let d9: BounceDuration = serde_json::from_str("86400").unwrap();
        assert_eq!(d9, BounceDuration::Cooldown24h);

        let d10: BounceDuration = serde_json::from_str("0").unwrap();
        assert_eq!(d10, BounceDuration::Permanent);

        let d11: BounceDuration = serde_json::from_str("3600").unwrap();
        assert_eq!(d11, BounceDuration::Custom(3600));

        // Test object format
        let d12: BounceDuration = serde_json::from_str("{\"custom\": 7200}").unwrap();
        assert_eq!(d12, BounceDuration::Custom(7200));

        // Test serialization round-trip
        let serialized = serde_json::to_string(&BounceDuration::Cooldown24h).unwrap();
        assert_eq!(serialized, "\"cooldown24h\"");
        let round_trip: BounceDuration = serde_json::from_str(&serialized).unwrap();
        assert_eq!(round_trip, BounceDuration::Cooldown24h);
    }

    #[test]
    fn test_rubric_bypass_incoming_followers_default_and_parse() {
        // Default is enabled.
        assert!(RuleRubric::default().bypass_incoming_followers);
        assert!(RuleRubric::new("block spam", Sensitivity::Medium).bypass_incoming_followers);

        // Legacy JSON without the field deserializes to the enabled default.
        let legacy: RuleRubric =
            serde_json::from_str(r#"{"prompt":"block spam","sensitivity":"medium"}"#).unwrap();
        assert!(legacy.bypass_incoming_followers);

        // Explicit opt-out is honored and round-trips.
        let parsed = RuleRubric::parse("block spam\nbypass_followers: false").unwrap();
        assert!(!parsed.bypass_incoming_followers);
        let round_trip: RuleRubric =
            serde_json::from_str(&serde_json::to_string(&parsed).unwrap()).unwrap();
        assert!(!round_trip.bypass_incoming_followers);

        // Invalid directive value is a typed config error.
        assert!(RuleRubric::parse("block spam\nbypass_followers: maybe").is_err());
    }

    #[test]
    fn test_rubric_parse_directives() {
        let rubric = RuleRubric::parse("Block crypto spam [duration: 24h]").unwrap();
        assert_eq!(rubric.prompt, "Block crypto spam");
        assert_eq!(rubric.bounce_duration, BounceDuration::Cooldown24h);

        let rubric7d = RuleRubric::parse("No harassment\ntimeout: 7d").unwrap();
        assert_eq!(rubric7d.prompt, "No harassment");
        assert_eq!(rubric7d.bounce_duration, BounceDuration::Timeout7d);
    }

    #[test]
    fn test_bounce_duration_numeric_and_object_edges() {
        // Exact numeric encodings map to named variants.
        assert_eq!(
            serde_json::from_str::<BounceDuration>("86400").unwrap(),
            BounceDuration::Cooldown24h
        );
        assert_eq!(
            serde_json::from_str::<BounceDuration>("604800").unwrap(),
            BounceDuration::Timeout7d
        );
        assert_eq!(
            serde_json::from_str::<BounceDuration>("2592000").unwrap(),
            BounceDuration::Timeout30d
        );
        // Negative i64 -> Permanent; positive i64 -> mapped/custom.
        assert_eq!(
            serde_json::from_str::<BounceDuration>("-5").unwrap(),
            BounceDuration::Permanent
        );
        assert_eq!(
            serde_json::from_str::<BounceDuration>("120").unwrap(),
            BounceDuration::Custom(120)
        );
        // Custom object form round-trips.
        let custom = BounceDuration::Custom(999);
        let ser = serde_json::to_string(&custom).unwrap();
        assert_eq!(ser, r#"{"custom":999}"#);
        assert_eq!(
            serde_json::from_str::<BounceDuration>(&ser).unwrap(),
            custom
        );
        // Malformed object rejected.
        assert!(serde_json::from_str::<BounceDuration>(r#"{"nope":1}"#).is_err());
    }

    #[test]
    fn test_bounce_duration_display_and_helpers() {
        let d = BounceDuration::Custom(3600);
        assert!(!d.to_db_string().is_empty());
        assert!(d.expires_at_us(1_000_000).is_some());
        assert!(BounceDuration::Permanent.expires_at_us(1_000_000).is_none());
    }

    #[test]
    fn test_rubric_builder_methods() {
        let r = RuleRubric::with_default_sensitivity("Block spam")
            .with_bounce_duration(BounceDuration::Cooldown24h);
        assert_eq!(r.prompt, "Block spam");
        assert_eq!(r.sensitivity, Sensitivity::Medium);
        assert_eq!(r.bounce_duration, BounceDuration::Cooldown24h);
    }

    #[test]
    fn test_rubric_parse_directive_forms() {
        // `sensitivity =` (bracket) form.
        let r = RuleRubric::parse("[sensitivity = \"high\"]\nBlock spam").unwrap();
        assert_eq!(r.sensitivity, Sensitivity::High);
        // `duration =` form.
        let r = RuleRubric::parse("[duration = \"7d\"]\nBlock spam").unwrap();
        assert_eq!(r.bounce_duration, BounceDuration::Timeout7d);
        // `timeout =` form.
        let r = RuleRubric::parse("[timeout = \"30d\"]\nBlock spam").unwrap();
        assert_eq!(r.bounce_duration, BounceDuration::Timeout30d);
        // `bypass_followers =` form.
        let r = RuleRubric::parse("[bypass_followers = \"false\"]\nBlock spam").unwrap();
        assert!(!r.bypass_incoming_followers);
        // Inline trailing directive with prompt text preserved.
        let r = RuleRubric::parse("Block spam [duration: 24h]").unwrap();
        assert_eq!(r.bounce_duration, BounceDuration::Cooldown24h);
        assert_eq!(r.prompt, "Block spam");
        // Inline trailing sensitivity directive.
        let r = RuleRubric::parse("Block spam [sensitivity: low]").unwrap();
        assert_eq!(r.sensitivity, Sensitivity::Low);
        // Invalid sensitivity surfaces a config error.
        assert!(RuleRubric::parse("[sensitivity: bogus]\nBlock").is_err());
        // Invalid bypass flag surfaces a config error.
        assert!(RuleRubric::parse("[bypass_followers: maybe]\nBlock").is_err());
        // Empty prompt after directive rejected.
        assert!(RuleRubric::parse("[sensitivity: high]").is_err());
    }

    #[test]
    fn test_sensitivity_deserialize_and_thresholds() {
        assert_eq!(
            serde_json::from_str::<Sensitivity>("\"high\"").unwrap(),
            Sensitivity::High
        );
        assert!(serde_json::from_str::<Sensitivity>("\"bogus\"").is_err());
        // Low sensitivity is the strictest (highest confidence bar).
        assert!(Sensitivity::Low.threshold() > Sensitivity::Medium.threshold());
    }

    #[test]
    fn test_rubric_parse_inline_trailing_directives() {
        // Inline `duration:` with no preceding prompt text leaves only the directive line.
        let r = RuleRubric::parse("Block spam\n[duration: 30d]").unwrap();
        assert_eq!(r.bounce_duration, BounceDuration::Timeout30d);
        assert_eq!(r.prompt, "Block spam");

        // Inline `timeout:` form.
        let r = RuleRubric::parse("Block spam [timeout: 24h]").unwrap();
        assert_eq!(r.bounce_duration, BounceDuration::Cooldown24h);
        assert_eq!(r.prompt, "Block spam");

        // Inline `sensitivity:` form.
        let r = RuleRubric::parse("Block spam [sensitivity: high]").unwrap();
        assert_eq!(r.sensitivity, Sensitivity::High);

        // A bracketed token that is NOT a recognized directive is kept as prompt text.
        let r = RuleRubric::parse("Block spam [note]").unwrap();
        assert!(r.prompt.contains("[note]"));

        // An unbalanced bracket keeps the raw line as prompt text.
        let r = RuleRubric::parse("Block spam [unclosed").unwrap();
        assert!(r.prompt.contains("[unclosed"));

        // `bypass_followers:` colon form.
        let r = RuleRubric::parse("[bypass_followers: false]\nBlock spam").unwrap();
        assert!(!r.bypass_incoming_followers);
    }

    #[test]
    fn test_bounce_duration_from_str_paths() {
        assert_eq!(
            "cooldown_24h".parse::<BounceDuration>().unwrap(),
            BounceDuration::Cooldown24h
        );
        assert_eq!(
            "1w".parse::<BounceDuration>().unwrap(),
            BounceDuration::Timeout7d
        );
        assert_eq!(
            "1m".parse::<BounceDuration>().unwrap(),
            BounceDuration::Timeout30d
        );
        assert_eq!(
            "3600".parse::<BounceDuration>().unwrap(),
            BounceDuration::Custom(3600)
        );
        assert_eq!(
            "3600s".parse::<BounceDuration>().unwrap(),
            BounceDuration::Custom(3600)
        );
        assert_eq!(
            "86400s".parse::<BounceDuration>().unwrap(),
            BounceDuration::Cooldown24h
        );
        assert_eq!(
            "0s".parse::<BounceDuration>().unwrap(),
            BounceDuration::Permanent
        );
        assert_eq!(
            serde_json::from_str::<BounceDuration>("\"3600s\"").unwrap(),
            BounceDuration::Custom(3600)
        );
        assert!("3600ms".parse::<BounceDuration>().is_err());
        assert!("s".parse::<BounceDuration>().is_err());
        assert!("-5s".parse::<BounceDuration>().is_err());
        assert!("nonsense".parse::<BounceDuration>().is_err());
        assert!(Sensitivity::Medium.threshold() > Sensitivity::High.threshold());
    }

    #[test]
    fn test_upgrade_legacy_prompts_preserves_custom_and_idempotent() {
        for &(legacy, expected) in LEGACY_PROMPT_UPGRADES {
            assert_eq!(upgrade_legacy_prompt_str(legacy), Some(expected));
            // Already-upgraded prompts are idempotent (return None).
            assert_eq!(upgrade_legacy_prompt_str(expected), None);

            let mut rubric = RuleRubric::new(legacy, Sensitivity::High)
                .with_bounce_duration(BounceDuration::Timeout7d)
                .with_bypass_incoming_followers(false);
            assert!(rubric.upgrade_legacy_prompt());
            assert_eq!(rubric.prompt, expected);
            assert_eq!(rubric.sensitivity, Sensitivity::High);
            assert_eq!(rubric.bounce_duration, BounceDuration::Timeout7d);
            assert!(!rubric.bypass_incoming_followers);
            assert!(!rubric.upgrade_legacy_prompt());
        }

        let mut custom = RuleRubric::with_default_sensitivity("Block all spoilers.");
        assert!(!custom.upgrade_legacy_prompt());
        assert_eq!(custom.prompt, "Block all spoilers.");
    }

    #[test]
    fn test_rubric_parse_multiple_inline_directives_and_max_length_cap() {
        let r = RuleRubric::parse(
            "Block spam [sensitivity: high] [duration: 24h] [bypass_followers: false]",
        )
        .unwrap();
        assert_eq!(r.prompt, "Block spam");
        assert_eq!(r.sensitivity, Sensitivity::High);
        assert_eq!(r.bounce_duration, BounceDuration::Cooldown24h);
        assert!(!r.bypass_incoming_followers);

        // Multiple directives on their own line with no prompt text still errors cleanly.
        assert!(RuleRubric::parse("[sensitivity: high] [duration: 24h]").is_err());

        // Equals-form inline directives also parse cleanly in a loop.
        let r_eq = RuleRubric::parse(
            "Block spam [sensitivity = low] [timeout = 7d] [bypass_followers = true]",
        )
        .unwrap();
        assert_eq!(r_eq.prompt, "Block spam");
        assert_eq!(r_eq.sensitivity, Sensitivity::Low);
        assert_eq!(r_eq.bounce_duration, BounceDuration::Timeout7d);
        assert!(r_eq.bypass_incoming_followers);

        // Prompt length cap: exactly MAX_RUBRIC_PROMPT_CHARS succeeds, +1 fails.
        let at_limit = "a".repeat(MAX_RUBRIC_PROMPT_CHARS);
        assert!(RuleRubric::parse(&at_limit).is_ok());
        let over_limit = "a".repeat(MAX_RUBRIC_PROMPT_CHARS + 1);
        assert!(RuleRubric::parse(&over_limit).is_err());
    }

    #[test]
    fn test_sensitivity_tightened_and_rubric_storm_defense_preserved() {
        assert_eq!(Sensitivity::Low.tightened(), Sensitivity::Medium);
        assert_eq!(Sensitivity::Medium.tightened(), Sensitivity::High);
        assert_eq!(Sensitivity::High.tightened(), Sensitivity::High);

        let custom_defense = StormDefensePolicy::default()
            .with_auto_detach_quotes(true)
            .with_auto_lock_replies(true)
            .with_auto_shield_min_severity(crate::dogpile::StormSeverity::High);
        let rubric =
            RuleRubric::new("Block spam", Sensitivity::Low).with_storm_defense(custom_defense);
        assert_eq!(rubric.storm_defense, custom_defense);
        let updated = rubric
            .parse_updating("Block spam and scams [sensitivity: medium]")
            .unwrap();
        assert_eq!(updated.sensitivity, Sensitivity::Medium);
        assert_eq!(updated.storm_defense, custom_defense);
    }
}
