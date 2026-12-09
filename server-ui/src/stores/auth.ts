import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { fetchAuthStatus, type AuthStatus } from '@/api/client'

export const useAuthStore = defineStore('auth', () => {
  // Authenticated flag — survives SPA navigation but resets on hard reload.
  // The server uses an HTTP-only session cookie as the real auth gate.
  const authenticated = ref(false)
  const username = ref('')
  // #8: effective dashboard role from system/info. null = unknown or
  // disableAuth; only an explicit 'viewer' hides write actions (the
  // server 403s viewer writes regardless — this is UX, not security).
  const role = ref<'admin' | 'viewer' | null>(null)
  const isViewer = computed(() => role.value === 'viewer')

  // Server-reported capabilities — loaded once on app start / login page mount.
  const capabilities = ref<AuthStatus>({ webauthn: false, password: true, oidc: false })
  const capabilitiesLoaded = ref(false)

  /** Call once when the Login page is shown. */
  async function loadCapabilities(): Promise<void> {
    if (capabilitiesLoaded.value) return
    capabilities.value = await fetchAuthStatus()
    capabilitiesLoaded.value = true
  }


  async function fetchStatus(): Promise<boolean> {
    try {
      const res = await fetch('/api/v1/system/info', { credentials: 'include' })
      authenticated.value = res.ok
      if (res.ok) {
        try {
          const body = await res.json()
          const r = body?.data?.auth?.role
          role.value = r === 'viewer' || r === 'admin' ? r : null
        } catch {
          role.value = null
        }
      }
      return res.ok
    } catch {
      authenticated.value = false
      return false
    }
  }

  function setAuthenticated(val: boolean, user = '') {
    authenticated.value = val
    username.value = user
  }

  async function loginWithPassword(user: string, pass: string): Promise<void> {
    const res = await fetch('/api/v1/auth/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: user, password: pass }),
    })
    if (res.status === 401) throw new Error('UNAUTHORIZED')
    if (!res.ok) throw new Error(`HTTP_${res.status}`)
    authenticated.value = true
    username.value = user
    role.value = 'admin'
  }

  async function logout(): Promise<void> {
    await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include' }).catch(() => {})
    authenticated.value = false
    username.value = ''
    role.value = null
    // Reset so the next login page load re-fetches capabilities.
    capabilitiesLoaded.value = false
  }

  return {
    authenticated,
    username,
    role,
    isViewer,
    capabilities,
    capabilitiesLoaded,
    loadCapabilities,
    fetchStatus,
    setAuthenticated,
    loginWithPassword,
    logout,
  }
})
