import {describe, expect, it, vi} from 'vitest'
import {mount} from '@vue/test-utils'
import P2pBadge from '../P2pBadge.vue'

// #7 slice 4: the badge reuses StatusBadge; the label comes from
// i18n, so stub the locale composable to echo the key.
vi.mock('@/composables/useLocale', () => ({
    useLocale: () => ({t: (k: string) => k}),
}))

function w(props: {state?: string; rttMs?: number} = {}) {
    return mount(P2pBadge, {props})
}

describe('P2pBadge', () => {
    it.each([
        ['direct', 'status-badge--online', 'p2p.direct'],
        ['negotiating', 'status-badge--pending', 'p2p.negotiating'],
        ['relay', 'status-badge--info', 'p2p.relay'],
        ['failed', 'status-badge--error', 'p2p.failed'],
    ])('state=%s renders %s with label %s', (state, cls, label) => {
        const wrapper = w({state})
        expect(wrapper.find('.status-badge').classes()).toContain(cls)
        expect(wrapper.find('.status-badge__label').text()).toBe(label)
    })

    it('shows RTT next to Direct, and only there', () => {
        expect(w({state: 'direct', rttMs: 12.34}).find('.status-badge__label').text())
            .toBe('p2p.direct · 12.3 ms')
        expect(w({state: 'relay', rttMs: 12.34}).find('.status-badge__label').text())
            .toBe('p2p.relay')
        expect(w({state: 'direct'}).find('.status-badge__label').text())
            .toBe('p2p.direct')
    })

    it('treats a missing or garbage state as negotiating', () => {
        expect(w({}).find('.status-badge__label').text()).toBe('p2p.negotiating')
        expect(w({state: 'bogus'}).find('.status-badge__label').text()).toBe('p2p.negotiating')
    })
})
