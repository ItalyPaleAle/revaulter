// Each settings tab's ID is also its path in the URL, for example `#/settings/credentials`
export type SettingsTab =
    | 'user'
    | 'credentials'
    | 'password'
    | 'signing-keys'
    | 'request-auth'
    | 'firewall'
    | 'audit-logs'

export type SettingsTabMeta = {
    id: SettingsTab
    label: string
    icon: string
}

export const defaultSettingsTab: SettingsTab = 'user'

// Tabs grouped into the sections of the settings menu
export const settingsTabSections: SettingsTabMeta[][] = [
    [
        { id: 'user', label: 'User', icon: 'user' },
        { id: 'credentials', label: 'Credentials', icon: 'fingerprint' },
        { id: 'password', label: 'Password', icon: 'lock-closed' },
    ],
    [{ id: 'signing-keys', label: 'Signing keys', icon: 'key-round' }],
    [
        { id: 'request-auth', label: 'Request auth', icon: 'lock-keyhole' },
        { id: 'firewall', label: 'Firewall', icon: 'brick-wall-shield' },
    ],
    [{ id: 'audit-logs', label: 'Audit logs', icon: 'scroll-text' }],
]

export const settingsTabs: SettingsTabMeta[] = settingsTabSections.flat()

export function isSettingsTab(value: unknown): value is SettingsTab {
    return typeof value === 'string' && settingsTabs.some((tab) => tab.id === value)
}

export function settingsTabPath(tab: SettingsTab): string {
    return `/settings/${tab}`
}
