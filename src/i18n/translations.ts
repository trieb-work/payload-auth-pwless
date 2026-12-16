import type { PluginLanguage } from '../types.js'

/**
 * Admin panel translations, injected into Payload's own i18n configuration
 * (`config.i18n`) under the `payloadAuthPlugin` namespace. Components read them
 * with `useTranslation()` and `t('payloadAuthPlugin:…')`, so the plugin UI
 * follows the admin panel's language switcher and can be extended by the
 * consuming app through `config.i18n.translations`.
 */
export const pluginTranslations = {
  de: {
    payloadAuthPlugin: {
      common: {
        cancel: 'Abbrechen',
        close: 'Schließen',
        loading: 'Wird geladen …',
        retry: 'Erneut versuchen',
        save: 'Speichern',
      },
      errors: {
        clientError: 'Keine Verbindung. Bitte prüfen Sie Ihr Internet.',
        generic: 'Etwas ist schiefgelaufen. Bitte versuchen Sie es erneut.',
        notSupported: 'Dieses Gerät oder dieser Browser unterstützt keine Passkeys.',
        passkeyCancelled:
          'Abgebrochen. Versuchen Sie es erneut oder lassen Sie sich einen Link schicken.',
        passkeyFailed:
          'Dieser Passkey gilt nicht mehr. Melden Sie sich per E-Mail an und speichern Sie einen neuen.',
        reauthRequired: 'Bitte melden Sie sich erneut an, um einen Passkey hinzuzufügen.',
        sessionExpired: 'Ihre Sitzung ist abgelaufen. Bitte melden Sie sich erneut an.',
        tooManyRequests: 'Zu viele Versuche. Bitte warten Sie kurz.',
      },
      magicLink: {
        description: 'Wir schicken Ihnen einen Anmeldelink. Ein Passwort brauchen Sie nicht.',
        emailLabel: 'E-Mail-Adresse',
        emailPlaceholder: 'name@firma.de',
        heading: 'Anmeldung',
        invalidEmail: 'Bitte geben Sie eine gültige E-Mail-Adresse ein.',
        sent: 'Link ist unterwegs – schauen Sie in Ihr Postfach.',
        submit: 'Anmeldelink senden',
        submitting: 'Wird gesendet …',
      },
      oauth: {
        signInWithMicrosoft: 'Mit Microsoft anmelden',
      },
      passkey: {
        added: 'Passkey gespeichert. Ab jetzt melden Sie sich ohne E-Mail an.',
        addFailed: 'Der Passkey konnte nicht gespeichert werden.',
        addPromptAccept: 'Passkey speichern',
        addPromptBody:
          'Speichern Sie einen Passkey auf diesem Gerät. Danach reicht Face ID, Touch ID oder Ihr Gerätecode.',
        addPromptDismiss: 'Später',
        addPromptTitle: 'Nächstes Mal ohne E-Mail anmelden?',
        createdAt: 'Erstellt',
        delete: 'Entfernen',
        deleteConfirm:
          'Passkey „{{name}}“ entfernen? Danach klappt die Anmeldung damit nicht mehr – auch nicht auf anderen Geräten mit synchronisierten Passkeys.',
        deleted: 'Passkey entfernt.',
        deviceNameLabel: 'Bezeichnung',
        deviceNamePlaceholder: 'z. B. iPhone',
        empty: 'Noch kein Passkey gespeichert.',
        lastUsedAt: 'Zuletzt verwendet',
        listHeading: 'Ihre Passkeys',
        loadFailed: 'Die Passkeys konnten nicht geladen werden.',
        loadForbidden: 'Sie sind nicht berechtigt, die Passkeys dieses Benutzers anzuzeigen.',
        loginButton: 'Mit Passkey anmelden',
        managementHeading: 'Passkeys',
        neverUsed: 'noch nie',
        passkeyDefaultName: 'Passkey',
        rename: 'Umbenennen',
        renamed: 'Bezeichnung gespeichert.',
        saveOnProfileHint:
          'Passkeys können nach dem Anlegen des Benutzers im Profil verwaltet werden.',
      },
      passwordLoginDisabled: {
        backToLogin: 'Zur Anmeldung',
        createFirstUserBody:
          'Die Registrierung per Passwort ist deaktiviert. Legen Sie den ersten Benutzer über ein Seed-Skript, eine Migration oder die Local API an.',
        forgotBody:
          'Passwort-Login ist deaktiviert, es gibt kein Passwort zurückzusetzen. Melden Sie sich mit einem Anmeldelink oder Passkey an.',
        heading: 'Nicht verfügbar',
      },
    },
  },
  en: {
    payloadAuthPlugin: {
      common: {
        cancel: 'Cancel',
        close: 'Close',
        loading: 'Loading …',
        retry: 'Try again',
        save: 'Save',
      },
      errors: {
        clientError: 'No connection. Please check your internet.',
        generic: 'Something went wrong. Please try again.',
        notSupported: 'This device or browser does not support passkeys.',
        passkeyCancelled: 'Cancelled. Try again or request a login link.',
        passkeyFailed: 'This passkey is no longer valid. Sign in by email and store a new one.',
        reauthRequired: 'Please sign in again to add a passkey.',
        sessionExpired: 'Your session expired. Please sign in again.',
        tooManyRequests: 'Too many attempts. Please wait a moment.',
      },
      magicLink: {
        description: 'We will email you a login link. You do not need a password.',
        emailLabel: 'Email address',
        emailPlaceholder: 'name@company.com',
        heading: 'Sign in',
        invalidEmail: 'Please enter a valid email address.',
        sent: 'Link is on its way – please check your inbox.',
        submit: 'Send login link',
        submitting: 'Sending …',
      },
      oauth: {
        signInWithMicrosoft: 'Sign in with Microsoft',
      },
      passkey: {
        added: 'Passkey saved. You can now sign in without an email.',
        addFailed: 'The passkey could not be saved.',
        addPromptAccept: 'Save passkey',
        addPromptBody:
          'Store a passkey on this device. Face ID, Touch ID or your device code is all you need afterwards.',
        addPromptDismiss: 'Later',
        addPromptTitle: 'Sign in without email next time?',
        createdAt: 'Created',
        delete: 'Remove',
        deleteConfirm:
          'Remove passkey “{{name}}”? Signing in with it will stop working – including on other devices with synced passkeys.',
        deleted: 'Passkey removed.',
        deviceNameLabel: 'Label',
        deviceNamePlaceholder: 'e.g. iPhone',
        empty: 'No passkey stored yet.',
        lastUsedAt: 'Last used',
        listHeading: 'Your passkeys',
        loadFailed: 'The passkeys could not be loaded.',
        loadForbidden: 'You are not permitted to view the passkeys of this user.',
        loginButton: 'Sign in with passkey',
        managementHeading: 'Passkeys',
        neverUsed: 'never',
        passkeyDefaultName: 'Passkey',
        rename: 'Rename',
        renamed: 'Label saved.',
        saveOnProfileHint: 'Passkeys can be managed on the profile once the user has been created.',
      },
      passwordLoginDisabled: {
        backToLogin: 'Back to sign in',
        createFirstUserBody:
          'Registration with a password is disabled. Create the first user with a seed script, a migration or the Local API.',
        forgotBody:
          'Password login is disabled, so there is no password to reset. Sign in with a magic link or a passkey instead.',
        heading: 'Not available',
      },
    },
  },
} as const

/**
 * Returns the plugin translations for a language, falling back to English.
 */
export function pluginTranslationsFor(language: null | string | undefined) {
  return language === 'de' ? pluginTranslations.de : pluginTranslations.en
}

/**
 * Resolves a language code from a request's `Accept-Language` header or an
 * explicit option, defaulting to English. Only languages the plugin ships are
 * returned, so a Persian `Accept-Language` cannot produce empty mails.
 */
export function resolveLanguage(preferred?: null | string): PluginLanguage {
  if (preferred === 'de' || preferred === 'en') {
    return preferred
  }
  if (typeof preferred === 'string' && preferred.toLowerCase().startsWith('de')) {
    return 'de'
  }
  return 'en'
}
