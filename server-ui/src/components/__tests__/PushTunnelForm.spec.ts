import {describe, expect, it, vi, beforeEach} from 'vitest'
import {mount, flushPromises} from '@vue/test-utils'
import PushTunnelForm from '../PushTunnelForm.vue'
import {ApiError} from '@/api/errors'
import * as api from '@/api'

vi.mock('@/api', () => ({
  pushTunnel: vi.fn(),
}))

vi.mock('@/composables/useLocale', () => ({
  useLocale: () => ({
    t: (key: string, params?: Record<string, unknown>) =>
      params ? `${key}:${JSON.stringify(params)}` : key,
  }),
}))

const mockShowToast = vi.fn()
vi.mock('@/composables/useToast', () => ({
  useToast: () => ({show: mockShowToast}),
}))

function mountForm(online = true) {
  return mount(PushTunnelForm, {props: {sessionId: 'sess-1', online}})
}

async function fillTcp(wrapper: ReturnType<typeof mountForm>) {
  const inputs = wrapper.findAll('input')
  await inputs[0].setValue('web') // name
  await inputs[1].setValue('127.0.0.1') // localIp
  await inputs[2].setValue('8080') // localPort
  await inputs[3].setValue('18080') // remotePort
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(api.pushTunnel).mockResolvedValue({
    name: 'web',
    sessionId: 'sess-1',
    remoteAddr: 'example.com:18080',
    origin: 'pushed',
  })
})

describe('PushTunnelForm', () => {
  it('creates via POST semantics and emits pushed', async () => {
    const wrapper = mountForm()
    await fillTcp(wrapper)
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.pushTunnel).toHaveBeenCalledWith(
      'sess-1',
      expect.objectContaining({
        name: 'web',
        protocol: 'tcp',
        localIp: '127.0.0.1',
        localPort: 8080,
        remotePort: 18080,
      }),
      false,
    )
    expect(wrapper.emitted('pushed')).toHaveLength(1)
    expect(mockShowToast).toHaveBeenCalled()
  })

  it('validates before calling the API', async () => {
    const wrapper = mountForm()
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.pushTunnel).not.toHaveBeenCalled()
    expect(wrapper.text()).toContain('push.errName')
  })

  it('maps 501/403/409/404/504 to their messages', async () => {
    for (const status of [501, 403, 409, 404, 504]) {
      vi.mocked(api.pushTunnel).mockRejectedValueOnce(
        new ApiError('http', {status, msg: 'server says no'}),
      )
      const wrapper = mountForm()
      await fillTcp(wrapper)
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      expect(wrapper.text()).toContain(`push.err${status}`)
      expect(wrapper.emitted('pushed')).toBeUndefined()
    }
  })

  it('sends http fields, masks the password, and clears it after sending', async () => {
    const wrapper = mountForm()
    const inputs = wrapper.findAll('input')
    await inputs[0].setValue('site')
    await wrapper.findAll('select')[0].setValue('http')
    const httpInputs = wrapper.findAll('input')
    // name, localIp, localPort, domains, locations, user, password, hostRewrite
    await httpInputs[2].setValue('3000')
    await httpInputs[3].setValue('a.example.com, b.example.com')
    await httpInputs[5].setValue('alice')
    const password = httpInputs[6]
    expect(password.attributes('type')).toBe('password')
    await password.setValue('s3cret')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.pushTunnel).toHaveBeenCalledWith(
      'sess-1',
      expect.objectContaining({
        protocol: 'http',
        domains: ['a.example.com', 'b.example.com'],
        basicAuthUser: 'alice',
        basicAuthPassword: 's3cret',
      }),
      false,
    )
    expect((password.element as HTMLInputElement).value).toBe('')
  })

  it('is disabled while the client is offline', async () => {
    const wrapper = mountForm(false)
    expect(wrapper.find('button[type="submit"]').attributes('disabled')).toBeDefined()
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.pushTunnel).not.toHaveBeenCalled()
  })
})
