package dev.securetasks.server

import jakarta.mail.Message
import jakarta.mail.Session
import jakarta.mail.Transport
import jakarta.mail.internet.InternetAddress
import jakarta.mail.internet.MimeMessage
import java.util.Properties

/**
 * Sends email through the company's own SMTP server. In the demo that's Mailpit
 * (web UI at http://127.0.0.1:8025), so nothing leaves the laptop.
 */
class Mailer(private val config: ServerConfig) {

    private val session: Session = Session.getInstance(
        Properties().apply {
            put("mail.smtp.host", config.smtpHost)
            put("mail.smtp.port", config.smtpPort.toString())
            put("mail.smtp.connectiontimeout", "5000")
            put("mail.smtp.timeout", "5000")
            if (config.smtpStartTls) {
                put("mail.smtp.starttls.enable", "true")
                put("mail.smtp.starttls.required", "true")
            }
            if (config.smtpUser != null) put("mail.smtp.auth", "true")
        },
    )

    fun send(to: String, subject: String, body: String) {
        val message = MimeMessage(session).apply {
            setFrom(InternetAddress(config.mailFrom))
            setRecipients(Message.RecipientType.TO, InternetAddress.parse(to, true))
            setSubject(subject, "UTF-8")
            setText(body, "UTF-8")
        }
        if (config.smtpUser != null) {
            Transport.send(message, config.smtpUser, config.smtpPassword ?: "")
        } else {
            Transport.send(message)
        }
    }
}
