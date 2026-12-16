import { createElement } from 'react'
import { renderToString } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'

const state = vi.hoisted(() => ({ documentId: undefined as number | string | undefined }))

vi.mock('@payloadcms/ui', () => ({
  toast: { error: vi.fn(), success: vi.fn() },
  useAuth: () => ({ user: { id: 'admin-1' } }),
  useDocumentInfo: () => ({ id: state.documentId }),
  useTranslation: () => ({ i18n: { t: (key: string) => key } }),
}))

vi.mock('@simplewebauthn/browser', () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(),
}))

const { PasskeyManagementField } = await import('./PasskeyManagementField.js')

describe('PasskeyManagementField on the create view', () => {
  it("does not expose the signed-in user's own passkeys", () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    state.documentId = undefined

    const html = renderToString(createElement(PasskeyManagementField, {}))

    expect(html).toContain('passkey-management-create-hint')
    expect(html).not.toContain('data-testid="passkey-management"')
    expect(html).not.toContain('passkey-add')
    expect(fetchMock).not.toHaveBeenCalled()

    vi.unstubAllGlobals()
  })

  it('renders the management UI for an existing document', () => {
    state.documentId = 'admin-1'

    const html = renderToString(createElement(PasskeyManagementField, {}))

    expect(html).not.toContain('passkey-management-create-hint')
  })
})
