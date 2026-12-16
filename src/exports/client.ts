export { AddPasskeyPrompt } from '../components/AddPasskeyPrompt'
export type { AddPasskeyPromptProps } from '../components/AddPasskeyPrompt'
export { AdminLoginButtons } from '../components/AdminLoginButtons'
export type { AdminLoginButtonsProps } from '../components/AdminLoginButtons'
export { AdminMagicLinkLogin } from '../components/AdminMagicLinkLogin'
export type { AdminMagicLinkLoginProps } from '../components/AdminMagicLinkLogin'
export { LoginForm } from '../components/LoginForm'
export type { LoginFormCopy, LoginFormProps } from '../components/LoginForm'
export { PasskeyManagementField } from '../components/PasskeyManagementField'
export type { PasskeyManagementFieldProps } from '../components/PasskeyManagementField'
export { PasswordLoginDisabled } from '../components/PasswordLoginDisabled'
export { PasswordLoginDisabledView } from '../components/PasswordLoginDisabledView'
export type { PasswordLoginDisabledViewProps } from '../components/PasswordLoginDisabledView'
export {
  ApiError,
  authenticateWithPasskey,
  DEFAULT_API_BASE,
  deletePasskey,
  dismissPasskeyPrompt,
  guessDeviceName,
  isPasskeyPromptDismissed,
  listPasskeys,
  passkeyErrorKey,
  registerPasskey,
  renamePasskey,
  supportsConditionalUI,
  supportsPasskeys,
} from '../components/shared/passkeyClient'
export type { PasskeyMetadata } from '../components/shared/passkeyClient'
export { usePluginT } from '../components/shared/usePluginT'
export type { PluginT } from '../components/shared/usePluginT'
