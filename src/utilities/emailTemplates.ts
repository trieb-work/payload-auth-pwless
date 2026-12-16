import type {
  EmailBrandingConfig,
  EmailMessageKey,
  EmailMessageOverrides,
  EmailMessageTranslateArgs,
  EmailTemplateName,
  MagicLinkEmailConfig,
  ResolvedAuthPluginOptions,
} from '../types.js'

import { type EmailTexts, magicLinkCopy, passkeyAddedCopy } from './emailMessages.js'

const DEFAULT_PRIMARY_COLOR = '#2563eb'

export interface ResolvedEmailBranding {
  footerText?: string
  locale?: string
  logoUrl?: string
  primaryColor: string
  productName: string
}

export interface RenderedEmail {
  html: string
  subject: string
  text: string
}

/**
 * Resolves the effective email configuration for a request: per-context config
 * takes precedence over the global `email` config.
 */
export function resolveEmailConfig(
  options: ResolvedAuthPluginOptions,
  context?: string,
): MagicLinkEmailConfig {
  const contextEmail = context ? options.contexts[context]?.email : undefined
  const messages: MagicLinkEmailConfig['messages'] = {}

  // Merged per language as well as per key: a context that overrides one text
  // must not drop the global copy for the other texts of that language.
  for (const source of [options.email.messages, contextEmail?.messages]) {
    for (const [language, copy] of Object.entries(source ?? {})) {
      messages[language] = { ...(messages[language] ?? {}), ...(copy ?? {}) }
    }
  }

  return {
    branding: { ...options.email.branding, ...contextEmail?.branding },
    buildEmailHTML: contextEmail?.buildEmailHTML ?? options.email.buildEmailHTML,
    from: contextEmail?.from ?? options.email.from,
    messages: Object.keys(messages).length > 0 ? messages : undefined,
    notifyOnPasskeyAdded:
      contextEmail?.notifyOnPasskeyAdded ?? options.email.notifyOnPasskeyAdded ?? true,
    subject: contextEmail?.subject ?? options.email.subject,
    translate: contextEmail?.translate ?? options.email.translate,
  }
}

/**
 * Resolves the `from` address. Falls back to `EMAIL_FROM_ADDRESS`, then a
 * generic default so a misconfigured deployment still fails loudly at the
 * mail provider instead of silently dropping the login mail.
 */
export function resolveEmailFrom(config: MagicLinkEmailConfig): string {
  return config.from || process.env.EMAIL_FROM_ADDRESS || 'noreply@localhost'
}

/**
 * The brand color is written into inline `style` attributes, so only a hex color
 * is accepted; anything else falls back to the default instead of being
 * interpolated into the markup.
 */
function sanitizeColor(value: string | undefined): string {
  return (
      typeof value === 'string' &&
        /^#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})$/i.test(value.trim())
    ) ?
      value.trim()
    : DEFAULT_PRIMARY_COLOR
}

/**
 * Applies defaults to the branding options. `rpName` doubles as the product
 * name so a single option brands both the authenticator prompt and the mails.
 */
export function resolveEmailBranding(
  config: MagicLinkEmailConfig,
  language: string,
  fallbackProductName: string,
): ResolvedEmailBranding {
  const branding: EmailBrandingConfig = config.branding ?? {}

  return {
    footerText: branding.footerText,
    locale: branding.locale ?? language,
    logoUrl: branding.logoUrl,
    primaryColor: sanitizeColor(branding.primaryColor),
    productName: branding.productName || fallbackProductName,
  }
}

/**
 * Picks the `email.messages` entry for a language tag: the language's own entry
 * (`'de'`) is the base, a region-specific one (`'de-AT'`) wins on top. Keys are
 * matched case-insensitively, so `'de-AT'` and `'de-at'` are the same language.
 */
function overridesForLanguage(
  messages: MagicLinkEmailConfig['messages'],
  language: string,
): EmailMessageOverrides {
  if (!messages) {
    return {}
  }

  const byTag: Record<string, EmailMessageOverrides> = {}

  for (const [key, copy] of Object.entries(messages)) {
    byTag[key.toLowerCase()] = copy ?? {}
  }

  const tag = language.toLowerCase()

  return { ...(byTag[tag.split('-')[0]] ?? {}), ...(byTag[tag] ?? {}) }
}

/**
 * Applies `email.messages` and `email.translate` on top of the built-in copy.
 *
 * `messages` replaces whole texts; `translate` runs afterwards for every text
 * and sees the effective default, so it can stay partial (return `undefined` for
 * everything it does not care about) and can interpolate variables the built-in
 * texts do not expose.
 */
function applyEmailTextOverrides(args: {
  config: MagicLinkEmailConfig
  language: string
  template: EmailTemplateName
  texts: EmailTexts
  variables: EmailMessageTranslateArgs['variables']
}): EmailTexts {
  const { config, language, template, variables } = args
  const overrides = overridesForLanguage(config.messages, language)
  const texts: Record<EmailMessageKey, string | undefined> = {
    body: args.texts.body,
    buttonLabel: args.texts.buttonLabel,
    fallbackNote: args.texts.fallbackNote,
    note: args.texts.note,
    preheader: args.texts.preheader,
    subject: args.texts.subject,
    title: args.texts.title,
  }
  const keys: EmailMessageKey[] = [
    'body',
    'buttonLabel',
    'fallbackNote',
    'note',
    'preheader',
    'subject',
    'title',
  ]

  for (const key of keys) {
    const override = overrides[key]

    if (typeof override === 'string') {
      texts[key] = override
    }

    const translated = config.translate?.({
      defaultText: texts[key] ?? '',
      key,
      language,
      template,
      variables,
    })

    if (typeof translated === 'string' && translated.length > 0) {
      texts[key] = translated
    }
  }

  return texts as EmailTexts
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

interface LayoutArgs {
  body: string
  branding: ResolvedEmailBranding
  buttonLabel?: string
  buttonUrl?: string
  fallbackNote?: string
  footerText?: string
  note?: string
  preheader: string
  title: string
}

/**
 * Responsive, table-based HTML email with fully inlined CSS.
 *
 * Inline styles carry the layout in clients that strip `<style>` blocks; the
 * small style block only adds the mobile font-size/padding tweaks.
 */
function renderEmailLayout(args: LayoutArgs): string {
  const { branding, buttonLabel, buttonUrl, fallbackNote, note, preheader, title } = args

  // Escaped exactly once, where it is written into the markup below.
  const footer = args.footerText ?? branding.footerText ?? branding.productName

  const button =
    buttonLabel && buttonUrl ?
      `<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 24px;">
            <tr><td align="center" style="background-color:${branding.primaryColor};border-radius:6px;">
              <a href="${escapeHtml(buttonUrl)}" style="display:inline-block;padding:14px 32px;color:#ffffff;font-size:16px;font-weight:600;text-decoration:none;font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">${escapeHtml(buttonLabel)}</a>
            </td></tr>
          </table>`
    : ''

  const fallback =
    fallbackNote && buttonUrl ?
      `<p style="margin:0 0 8px;color:#6b7280;font-size:13px;line-height:1.5;">${escapeHtml(fallbackNote)}</p>
         <p style="margin:0 0 24px;color:${branding.primaryColor};font-size:13px;line-height:1.5;word-break:break-all;">${escapeHtml(buttonUrl)}</p>`
    : ''

  const noteBlock =
    note ?
      `<p style="margin:0;color:#6b7280;font-size:13px;line-height:1.5;">${escapeHtml(note)}</p>`
    : ''

  const logo =
    branding.logoUrl ?
      `<img src="${escapeHtml(branding.logoUrl)}" alt="${escapeHtml(branding.productName)}" width="160" style="display:block;margin:0 auto 16px;max-width:160px;height:auto;border:0;" />`
    : ''

  return `<!DOCTYPE html>
<html lang="${branding.locale ?? 'en'}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="color-scheme" content="light only" />
<title>${escapeHtml(title)}</title>
<style>
  @media only screen and (max-width:600px) {
    .pa-card { width: 100% !important; }
    .pa-pad { padding: 24px !important; }
    .pa-title { font-size: 20px !important; }
  }
</style>
</head>
<body style="margin:0;padding:0;background-color:#f3f4f6;font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
<div style="display:none;font-size:1px;color:#f3f4f6;max-height:0;overflow:hidden;">${escapeHtml(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f3f4f6;">
  <tr>
    <td align="center" style="padding:32px 16px;">
      <table role="presentation" class="pa-card" width="520" cellpadding="0" cellspacing="0" style="width:520px;max-width:520px;background-color:#ffffff;border-radius:10px;overflow:hidden;">
        <tr>
          <td class="pa-pad" style="padding:32px 40px 8px;text-align:center;">
            ${logo}
          </td>
        </tr>
        <tr>
          <td class="pa-pad" style="padding:16px 40px 40px;">
            <h1 class="pa-title" style="margin:0 0 16px;color:#111827;font-size:22px;line-height:1.3;font-weight:700;text-align:center;">${escapeHtml(title)}</h1>
            <p style="margin:0 0 24px;color:#374151;font-size:15px;line-height:1.6;">${escapeHtml(args.body)}</p>
            <div style="text-align:center;">${button}</div>
            ${fallback}
            ${noteBlock}
          </td>
        </tr>
        <tr>
          <td class="pa-pad" style="padding:20px 40px;background-color:#f9fafb;border-top:1px solid #e5e7eb;">
            <p style="margin:0;color:#9ca3af;font-size:12px;line-height:1.5;text-align:center;">${escapeHtml(footer)}</p>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>`
}

function renderPlainText(args: {
  body: string
  buttonLabel?: string
  buttonUrl?: string
  note?: string
  title: string
  url: string
}): string {
  return [args.title, '', args.body, '', `${args.url}`, '', args.note ?? '']
    .filter((line, index, all) => !(line === '' && all[index - 1] === ''))
    .join('\n')
    .trim()
}

/**
 * Neutral branded default magic link email. Kept internal: it renders the
 * already-resolved texts, so `email.messages` / `email.translate` and per-context
 * overrides are honoured. Apps that want full control pass `buildEmailHTML`.
 */
function buildDefaultMagicLinkEmail(args: {
  branding: ResolvedEmailBranding
  copy: EmailTexts
  url: string
}): string {
  const { copy } = args

  return renderEmailLayout({
    body: copy.body,
    branding: args.branding,
    buttonLabel: copy.buttonLabel,
    buttonUrl: args.url,
    fallbackNote: copy.fallbackNote,
    note: copy.note,
    preheader: copy.preheader,
    title: copy.title,
  })
}

/**
 * Builds the magic link email: HTML, plain-text alternative and subject.
 */
export async function buildMagicLinkEmail(
  options: ResolvedAuthPluginOptions,
  args: {
    context?: string
    email: string
    language: string
    recipientName?: string
    url: string
  },
): Promise<RenderedEmail> {
  const config = resolveEmailConfig(options, args.context)
  const branding = resolveEmailBranding(config, args.language, options.rpName)
  const language = branding.locale ?? args.language
  const validityMinutes = Math.max(1, Math.round(options.tokens.magicLinkValidity / 60))

  const defaultCopy = magicLinkCopy({
    language,
    productName: branding.productName,
    recipientName: args.recipientName,
    validityMinutes,
  })

  const copy = applyEmailTextOverrides({
    config,
    language,
    template: 'magicLink',
    // A static `email.subject` is the language-agnostic base: a per-language
    // `email.messages.<lang>.subject` and `email.translate` still replace it.
    texts: {
      ...defaultCopy,
      subject:
        typeof config.subject === 'string' && config.subject ? config.subject : defaultCopy.subject,
    },
    variables: {
      productName: branding.productName,
      recipientName: args.recipientName,
      validityMinutes,
    },
  })

  const html =
    config.buildEmailHTML ?
      await config.buildEmailHTML({
        context: args.context,
        email: args.email,
        language,
        url: args.url,
      })
    : buildDefaultMagicLinkEmail({ branding, copy, url: args.url })

  const subject =
    typeof config.subject === 'function' ? config.subject({ context: args.context }) : copy.subject

  return {
    html,
    subject,
    text: renderPlainText({
      body: copy.body,
      buttonLabel: copy.buttonLabel,
      note: copy.note,
      title: copy.title,
      url: args.url,
    }),
  }
}

/**
 * Builds the "new passkey added" security notification.
 */
export function buildPasskeyAddedEmail(
  options: ResolvedAuthPluginOptions,
  args: { context?: string; deviceName: string; language: string },
): RenderedEmail {
  const config = resolveEmailConfig(options, args.context)
  const branding = resolveEmailBranding(config, args.language, options.rpName)
  const language = branding.locale ?? args.language

  const copy = applyEmailTextOverrides({
    config,
    language,
    template: 'passkeyAdded',
    texts: passkeyAddedCopy({
      deviceName: args.deviceName,
      language,
      productName: branding.productName,
    }),
    variables: { deviceName: args.deviceName, productName: branding.productName },
  })

  return {
    html: renderEmailLayout({
      body: copy.body,
      branding,
      note: copy.note,
      preheader: copy.preheader,
      title: copy.title,
    }),
    subject: copy.subject,
    text: renderPlainText({
      body: copy.body,
      note: copy.note,
      title: copy.title,
      url: '',
    }),
  }
}
