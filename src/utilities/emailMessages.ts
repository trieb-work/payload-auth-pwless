/**
 * Built-in texts for the plugin's transactional emails, in German and English.
 *
 * The copy is deliberately generic: it names the action ("sign in"), never a
 * product, brand, industry or audience. Wording and additional languages belong
 * to the consuming app — see `email.messages` and `email.translate`, which
 * override these texts without forking the templates.
 */
export interface EmailCopy {
  /** Label of the call-to-action button. Omitted for mails without a CTA. */
  buttonLabel?: string
  /** Hint shown under the button with the raw URL as a fallback. */
  fallbackNote: string
  /** Small print under the button. */
  note: string
  /** Inbox preview line. */
  preheader: string
  subject: string
  title: string
}

/**
 * Every text of one mail: the shared `EmailCopy` plus the body paragraph.
 */
export type EmailTexts = { body: string } & EmailCopy

export interface MagicLinkCopyArgs {
  /** BCP-47 language tag; German copy is used for `de*`, English otherwise. */
  language: string
  productName: string
  /** First name of the recipient, when known. */
  recipientName?: string
  validityMinutes: number
}

export interface PasskeyAddedCopyArgs {
  deviceName: string
  /** BCP-47 language tag; German copy is used for `de*`, English otherwise. */
  language: string
  productName: string
}

/**
 * True for every `de` tag (`'de'`, `'de-DE'`, `'de-AT'`). Everything else uses
 * the English copy, so an app that added a language through `email.messages`
 * still gets a complete mail for its un-overridden keys.
 */
function isGermanLanguage(language: string): boolean {
  return language.toLowerCase().startsWith('de')
}

function greeting(language: string, recipientName?: string): string {
  if (recipientName) {
    return isGermanLanguage(language) ? `Hallo ${recipientName},` : `Hi ${recipientName},`
  }

  return isGermanLanguage(language) ? 'Hallo,' : 'Hello,'
}

export function magicLinkCopy(args: MagicLinkCopyArgs): EmailTexts {
  const { language, productName, recipientName, validityMinutes } = args

  if (isGermanLanguage(language)) {
    return {
      body: `${greeting(language, recipientName)} tippen Sie auf den Button, um sich bei ${productName} anzumelden. Ein Passwort brauchen Sie nicht.`,
      buttonLabel: 'Jetzt anmelden',
      fallbackNote:
        'Falls der Button nicht funktioniert, kopieren Sie diesen Link in die Adresszeile Ihres Browsers:',
      note: `Der Link gilt ${validityMinutes} Minuten und funktioniert einmal. Sie haben das nicht angefordert? Dann ignorieren Sie diese E-Mail.`,
      preheader: `Ihr Anmeldelink für ${productName} – gültig für ${validityMinutes} Minuten.`,
      subject: `Ihr Anmeldelink – ${productName}`,
      title: 'Ihre Anmeldung',
    }
  }

  return {
    body: `${greeting(language, recipientName)} tap the button to sign in to ${productName}. You do not need a password.`,
    buttonLabel: 'Sign in now',
    fallbackNote: 'If the button does not work, copy this link into your browser address bar:',
    note: `This link is valid for ${validityMinutes} minutes and works once. Did not request it? Then simply ignore this email.`,
    preheader: `Your login link for ${productName} – valid for ${validityMinutes} minutes.`,
    subject: `Your login link – ${productName}`,
    title: 'Your sign-in link',
  }
}

export function passkeyAddedCopy(args: PasskeyAddedCopyArgs): EmailTexts {
  const { deviceName, language, productName } = args

  if (isGermanLanguage(language)) {
    return {
      body: `Für Ihr Konto bei ${productName} wurde ein neuer Passkey „${deviceName}“ gespeichert. Ab sofort können Sie sich auf diesem Gerät ohne E-Mail anmelden.`,
      fallbackNote: '',
      note: 'Sie waren das nicht? Dann entfernen Sie den Passkey in Ihren Kontoeinstellungen und lassen Sie sich einen neuen Anmeldelink schicken.',
      preheader: `Neuer Passkey „${deviceName}“ für Ihr Konto.`,
      subject: `Neuer Passkey hinzugefügt – ${productName}`,
      title: 'Neuer Passkey hinzugefügt',
    }
  }

  return {
    body: `A new passkey “${deviceName}” was stored for your ${productName} account. You can now sign in on this device without an email.`,
    fallbackNote: '',
    note: 'Was this not you? Remove the passkey in your account settings and request a fresh login link.',
    preheader: `New passkey “${deviceName}” for your account.`,
    subject: `New passkey added – ${productName}`,
    title: 'New passkey added',
  }
}
