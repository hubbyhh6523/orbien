<script setup lang="ts">
import {computed, ref} from 'vue'
import InlineAlert from '@/components/InlineAlert.vue'
import {pushTunnel, type PushTunnelReq} from '@/api'
import {ApiError} from '@/api/errors'
import {useLocale} from '@/composables/useLocale'
import {useToast} from '@/composables/useToast'

// #10, slice 3: push a tunnel to this connected client. The API does
// not expose client capabilities, so an old client is reported by the
// 501 the push returns, not hidden upfront.
const props = defineProps<{sessionId: string; online: boolean}>()
const emit = defineEmits<{(e: 'pushed'): void}>()

const {t} = useLocale()
const {show: showToast} = useToast()

const name = ref('')
const protocol = ref<PushTunnelReq['protocol']>('tcp')
const replace = ref(false)
const localIp = ref('127.0.0.1')
const localPort = ref('')
const remotePort = ref('')
const domains = ref('')
const locations = ref('')
const basicAuthUser = ref('')
const basicAuthPassword = ref('')
const hostHeaderRewrite = ref('')
const submitting = ref(false)
const error = ref('')

const isHttp = computed(() => protocol.value === 'http' || protocol.value === 'https')

function splitList(raw: string): string[] {
  return raw.split(',').map((s) => s.trim()).filter(Boolean)
}

function portInRange(raw: string): boolean {
  const n = Number(raw)
  return Number.isInteger(n) && n >= 1 && n <= 65535
}

function validate(): string {
  if (!name.value.trim()) return t('push.errName')
  if (!portInRange(localPort.value)) return t('push.errLocalPort')
  if (!isHttp.value && !portInRange(remotePort.value)) return t('push.errRemotePort')
  if (isHttp.value && splitList(domains.value).length === 0) return t('push.errDomains')
  return ''
}

function errorMessage(e: unknown): string {
  if (e instanceof ApiError && e.code === 'http') {
    const status = e.params?.status
    if (status === 501) return t('push.err501')
    if (status === 403) return t('push.err403')
    if (status === 409) return t('push.err409')
    if (status === 404) return t('push.err404')
    if (status === 504) return t('push.err504')
    const msg = typeof e.params?.msg === 'string' ? e.params.msg : `${status}`
    return t('push.errGeneric', {msg})
  }
  return t('push.errGeneric', {msg: e instanceof Error ? e.message : String(e)})
}

async function onSubmit() {
  if (submitting.value || !props.online) return
  error.value = validate()
  if (error.value) return
  const req: PushTunnelReq = {
    name: name.value.trim(),
    protocol: protocol.value,
    localIp: localIp.value.trim() || undefined,
    localPort: Number(localPort.value),
  }
  if (!isHttp.value) req.remotePort = Number(remotePort.value)
  if (isHttp.value) {
    req.domains = splitList(domains.value)
    const locs = splitList(locations.value)
    if (locs.length) req.locations = locs
    if (basicAuthUser.value.trim()) req.basicAuthUser = basicAuthUser.value.trim()
    if (basicAuthPassword.value) req.basicAuthPassword = basicAuthPassword.value
    if (hostHeaderRewrite.value.trim()) req.hostHeaderRewrite = hostHeaderRewrite.value.trim()
  }
  submitting.value = true
  try {
    const resp = await pushTunnel(props.sessionId, req, replace.value)
    // The password is write-only: drop it from the form as soon as it
    // has been sent, success or failure.
    basicAuthPassword.value = ''
    showToast('info', t('push.success', {name: resp.name, addr: resp.remoteAddr}))
    emit('pushed')
  } catch (e) {
    basicAuthPassword.value = ''
    error.value = errorMessage(e)
  } finally {
    submitting.value = false
  }
}
</script>

<template>
  <section class="push-panel card">
    <div class="push-header">
      <h3>{{ t('push.title') }}</h3>
    </div>
    <form class="push-form" @submit.prevent="onSubmit">
      <p class="push-hint">{{ t('push.hint') }}</p>
      <InlineAlert v-if="error" variant="error">{{ error }}</InlineAlert>
      <div class="push-grid">
        <label class="field">
          <span>{{ t('push.name') }}</span>
          <input v-model="name" type="text" autocomplete="off" :disabled="!online"/>
        </label>
        <label class="field">
          <span>{{ t('push.protocol') }}</span>
          <select v-model="protocol" :disabled="!online">
            <option value="tcp">tcp</option>
            <option value="udp">udp</option>
            <option value="http">http</option>
            <option value="https">https</option>
            <option value="tcpmux">tcpmux</option>
          </select>
        </label>
        <label class="field">
          <span>{{ t('push.mode') }}</span>
          <select v-model="replace" :disabled="!online">
            <option :value="false">{{ t('push.modeCreate') }}</option>
            <option :value="true">{{ t('push.modeReplace') }}</option>
          </select>
        </label>
        <label class="field">
          <span>{{ t('push.localIp') }}</span>
          <input v-model="localIp" type="text" autocomplete="off" :disabled="!online"/>
        </label>
        <label class="field">
          <span>{{ t('push.localPort') }}</span>
          <input v-model="localPort" type="number" min="1" max="65535" :disabled="!online"/>
        </label>
        <label v-if="!isHttp" class="field">
          <span>{{ t('push.remotePort') }}</span>
          <input v-model="remotePort" type="number" min="1" max="65535" :disabled="!online"/>
        </label>
        <template v-if="isHttp">
          <label class="field">
            <span>{{ t('push.domains') }}</span>
            <input v-model="domains" type="text" autocomplete="off"
                   :placeholder="t('push.domainsHint')" :disabled="!online"/>
          </label>
          <label class="field">
            <span>{{ t('push.locations') }}</span>
            <input v-model="locations" type="text" autocomplete="off"
                   :placeholder="t('push.locationsHint')" :disabled="!online"/>
          </label>
          <label class="field">
            <span>{{ t('push.basicAuthUser') }}</span>
            <input v-model="basicAuthUser" type="text" autocomplete="off" :disabled="!online"/>
          </label>
          <label class="field">
            <span>{{ t('push.basicAuthPassword') }}</span>
            <input v-model="basicAuthPassword" type="password"
                   autocomplete="new-password" :disabled="!online"/>
          </label>
          <label class="field">
            <span>{{ t('push.hostHeaderRewrite') }}</span>
            <input v-model="hostHeaderRewrite" type="text" autocomplete="off" :disabled="!online"/>
          </label>
        </template>
      </div>
      <div class="push-actions">
        <button type="submit" class="push-btn" :disabled="!online || submitting">
          {{ submitting ? t('push.submitting') : t('push.submit') }}
        </button>
      </div>
    </form>
  </section>
</template>

<style scoped>
.push-panel {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  overflow: hidden;
}

.push-header {
  padding: 0.95rem 1.15rem;
  border-bottom: 1px solid var(--line);
}

.push-header h3 {
  margin: 0;
  font-size: 0.95rem;
  font-weight: 650;
}

.push-form {
  display: flex;
  flex-direction: column;
  gap: 0.9rem;
  padding: 0.95rem 1.15rem 1.15rem;
}

.push-hint {
  margin: 0;
  font-size: 0.82rem;
  color: var(--muted);
}

.push-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
  gap: 0.75rem 1rem;
}

.field {
  display: flex;
  flex-direction: column;
  gap: 0.3rem;
  font-size: 0.8rem;
  color: var(--muted);
}

.field input,
.field select {
  padding: 0.45rem 0.6rem;
  border-radius: var(--radius);
  border: 1px solid var(--line);
  background: color-mix(in srgb, var(--muted) 6%, transparent);
  color: var(--text);
  font: inherit;
  font-size: 0.85rem;
}

.field input:disabled,
.field select:disabled {
  opacity: 0.55;
}

.push-actions {
  display: flex;
  justify-content: flex-end;
}

.push-btn {
  border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
  background: var(--accent-soft);
  color: var(--accent-text);
  font: inherit;
  font-size: 0.85rem;
  font-weight: 650;
  padding: 0.45rem 0.95rem;
  border-radius: var(--radius);
  cursor: pointer;
}

.push-btn:hover:not(:disabled) {
  border-color: var(--accent);
}

.push-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}
</style>
