import type {
  EmailBrandingConfig,
  MagicLinkEmailConfig,
  PluginLanguage,
  ResolvedAuthPluginOptions,
} from '../types'

import { magicLinkCopy, passkeyAddedCopy } from './emailMessages'

const DEFAULT_PRIMARY_COLOR = '#2563eb'

export interface ResolvedEmailBranding {
  footerText?: string
  locale?: PluginLanguage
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

  return {
    branding: { ...options.email.branding, ...contextEmail?.branding },
    buildEmailHTML: contextEmail?.buildEmailHTML ?? options.email.buildEmailHTML,
    from: contextEmail?.from ?? options.email.from,
    notifyOnPasskeyAdded:
      contextEmail?.notifyOnPasskeyAdded ?? options.email.notifyOnPasskeyAdded ?? true,
    subject: contextEmail?.subject ?? options.email.subject,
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
 * Applies defaults to the branding options. `rpName` doubles as the product
 * name so a single option brands both the authenticator prompt and the mails.
 */
export function resolveEmailBranding(
  config: MagicLinkEmailConfig,
  language: PluginLanguage,
  fallbackProductName: string,
): ResolvedEmailBranding {
  const branding: EmailBrandingConfig = config.branding ?? {}

  return {
    footerText: branding.footerText,
    locale: branding.locale ?? language,
    logoUrl: branding.logoUrl,
    primaryColor: branding.primaryColor || DEFAULT_PRIMARY_COLOR,
    productName: branding.productName || fallbackProductName,
  }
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

  const footer = args.footerText ?? branding.footerText ?? `${escapeHtml(branding.productName)}`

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
 * Neutral branded default magic link email. Exported so consuming apps can use
 * it as the basis for `buildEmailHTML`.
 */
export function buildDefaultMagicLinkEmail(args: {
  branding: ResolvedEmailBranding
  language: PluginLanguage
  productName: string
  recipientName?: string
  url: string
  validityMinutes: number
}): string {
  const copy = magicLinkCopy({
    language: args.language,
    productName: args.productName,
    recipientName: args.recipientName,
    validityMinutes: args.validityMinutes,
  })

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
    language: PluginLanguage
    recipientName?: string
    url: string
  },
): Promise<RenderedEmail> {
  const config = resolveEmailConfig(options, args.context)
  const branding = resolveEmailBranding(config, args.language, options.rpName)
  const language = branding.locale ?? args.language
  const validityMinutes = Math.max(1, Math.round(options.tokens.magicLinkValidity / 60))

  const copy = magicLinkCopy({
    language,
    productName: branding.productName,
    recipientName: args.recipientName,
    validityMinutes,
  })

  const html =
    config.buildEmailHTML ?
      await config.buildEmailHTML({
        context: args.context,
        email: args.email,
        language,
        url: args.url,
      })
    : buildDefaultMagicLinkEmail({
        branding,
        language,
        productName: branding.productName,
        recipientName: args.recipientName,
        url: args.url,
        validityMinutes,
      })

  const subject =
    typeof config.subject === 'function' ?
      config.subject({ context: args.context })
    : config.subject || copy.subject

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
  args: { context?: string; deviceName: string; language: PluginLanguage },
): RenderedEmail {
  const config = resolveEmailConfig(options, args.context)
  const branding = resolveEmailBranding(config, args.language, options.rpName)
  const language = branding.locale ?? args.language

  const copy = passkeyAddedCopy({
    deviceName: args.deviceName,
    language,
    productName: branding.productName,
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
