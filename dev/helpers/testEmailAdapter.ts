import type { EmailAdapter, SendEmailOptions } from 'payload'

/**
 * Captured messages, so integration tests can read the magic link out of the
 * email that was actually sent. Dev/test only — never used in production.
 *
 * The shape is declared explicitly (instead of extending Payload's
 * `SendEmailOptions`, which is derived from nodemailer's types) so the helper
 * keeps working even when nodemailer is not installed.
 */
export interface CapturedEmail {
  capturedAt: Date
  html?: string
  subject?: string
  text?: string
  to?: unknown
}

export const sentEmails: CapturedEmail[] = []

export function resetSentEmails(): void {
  sentEmails.length = 0
}

function recipientAddresses(to: unknown): string[] {
  const recipients = Array.isArray(to) ? to : [to]

  return recipients.flatMap((recipient): string[] => {
    if (typeof recipient === 'string') {
      return [recipient]
    }

    if (recipient && typeof recipient === 'object' && 'address' in recipient) {
      const address = (recipient as { address?: unknown }).address
      return typeof address === 'string' ? [address] : []
    }

    return []
  })
}

export function findLastEmailTo(to: string): CapturedEmail | undefined {
  const normalized = to.toLowerCase().trim()

  return [...sentEmails]
    .reverse()
    .find((email) =>
      recipientAddresses(email.to).some((address) => address.toLowerCase().trim() === normalized),
    )
}

/**
 * No-op email adapter for the dev/test app. Records the message in memory and
 * logs it instead of sending real mail, so the zero-config dev experience never
 * needs SMTP secrets.
 */
export const testEmailAdapter: EmailAdapter = ({ payload }) => ({
  name: 'test-email-adapter',
  defaultFromAddress: 'dev@payload-auth.local',
  defaultFromName: 'payload-auth dev',
  sendEmail: async (message: SendEmailOptions) => {
    const raw = message as unknown as {
      html?: string
      subject?: string
      text?: string
      to?: unknown
    }

    sentEmails.push({
      capturedAt: new Date(),
      html: raw.html,
      subject: raw.subject,
      text: raw.text,
      to: raw.to,
    })

    payload.logger.info({ subject: raw.subject, to: raw.to }, '[testEmailAdapter] email')

    return Promise.resolve()
  },
})
