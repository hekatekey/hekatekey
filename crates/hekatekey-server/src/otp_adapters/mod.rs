//! Outbound infrastructure adapters implementing
//! [`hekatekey_identity::otp_channel::OtpSender`]:
//!
//! - [`twilio::TwilioOtpAdapter`]: Twilio Messaging API (SMS and WhatsApp)
//! - [`webhook::WebhookOtpAdapter`]: HMAC-SHA256 signed HTTP webhook
//! - [`CompositeOtpSender`]: routes each [`OtpChannel`] (`Email`, `Sms`,
//!   `WhatsApp`) to its configured adapter.

pub mod twilio;
pub mod webhook;

use std::sync::Arc;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::mailer::Mailer;
use hekatekey_identity::otp_channel::{EmailOtpAdapter, OtpChannel, OtpDelivery, OtpSender};

/// Multi-channel router delegating each [`OtpChannel`] to its registered
/// [`OtpSender`] adapter.
#[derive(Clone, Default)]
pub struct CompositeOtpSender {
    email: Option<Arc<dyn OtpSender>>,
    sms: Option<Arc<dyn OtpSender>>,
    whatsapp: Option<Arc<dyn OtpSender>>,
}

impl CompositeOtpSender {
    /// Empty composite sender with no enabled channels.
    pub fn new() -> Self {
        Self::default()
    }

    /// Composite sender with [`OtpChannel::Email`] backed by `mailer`.
    pub fn from_mailer(mailer: Arc<dyn Mailer>) -> Self {
        Self::new().with_email(Arc::new(EmailOtpAdapter::new(mailer)))
    }

    pub fn with_email(mut self, sender: Arc<dyn OtpSender>) -> Self {
        self.email = Some(sender);
        self
    }

    pub fn with_sms(mut self, sender: Arc<dyn OtpSender>) -> Self {
        self.sms = Some(sender);
        self
    }

    pub fn with_whatsapp(mut self, sender: Arc<dyn OtpSender>) -> Self {
        self.whatsapp = Some(sender);
        self
    }

    /// Register `sender` for every channel it reports via
    /// [`OtpSender::supports`].
    pub fn with_adapter(mut self, sender: Arc<dyn OtpSender>) -> Self {
        if sender.supports(OtpChannel::Email) {
            self.email = Some(sender.clone());
        }
        if sender.supports(OtpChannel::Sms) {
            self.sms = Some(sender.clone());
        }
        if sender.supports(OtpChannel::WhatsApp) {
            self.whatsapp = Some(sender);
        }
        self
    }

    fn route(&self, channel: OtpChannel) -> Option<&Arc<dyn OtpSender>> {
        match channel {
            OtpChannel::Email => self.email.as_ref(),
            OtpChannel::Sms => self.sms.as_ref(),
            OtpChannel::WhatsApp => self.whatsapp.as_ref(),
        }
    }
}

#[async_trait]
impl OtpSender for CompositeOtpSender {
    async fn send(&self, delivery: &OtpDelivery) -> Result<(), Error> {
        let Some(adapter) = self.route(delivery.channel) else {
            return Err(Error::bad_request(format!(
                "OTP channel `{}` is not configured",
                delivery.channel
            )));
        };
        adapter.send(delivery).await
    }

    fn supports(&self, channel: OtpChannel) -> bool {
        self.route(channel)
            .is_some_and(|adapter| adapter.supports(channel))
    }

    fn delivers(&self, channel: OtpChannel) -> bool {
        self.route(channel)
            .is_some_and(|adapter| adapter.delivers(channel))
    }
}

#[cfg(test)]
mod tests {
    use hekatekey_identity::mailer::LogMailer;
    use hekatekey_identity::otp_channel::LogOtpSender;

    use super::*;

    #[test]
    fn routes_channels_independently() {
        let sender =
            CompositeOtpSender::from_mailer(Arc::new(LogMailer)).with_sms(Arc::new(LogOtpSender));
        assert!(sender.supports(OtpChannel::Email));
        assert!(sender.supports(OtpChannel::Sms));
        assert!(!sender.supports(OtpChannel::WhatsApp));
        assert!(!sender.delivers(OtpChannel::Email));
        assert!(!sender.delivers(OtpChannel::Sms));
        assert_eq!(
            sender.enabled_channels(),
            vec![OtpChannel::Email, OtpChannel::Sms]
        );
    }
}
