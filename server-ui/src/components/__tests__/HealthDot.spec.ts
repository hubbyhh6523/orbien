import {describe, expect, it, vi} from 'vitest'
import {mount} from '@vue/test-utils'
import HealthDot from '../HealthDot.vue'

// #4: the health dot reuses StatusBadge; the label comes from i18n,
// so stub the locale composable to echo the key.
vi.mock('@/composables/useLocale', () => ({
    useLocale: () => ({t: (k: string) => k}),
}))

function w(props: {health?: string} = {}) {
    return mount(HealthDot, {props})
}

describe('HealthDot', () => {
    it.each([
        ['healthy', 'status-badge--online', 'health.healthy'],
        ['unhealthy', 'status-badge--error', 'health.unhealthy'],
        ['unknown', 'status-badge--pending', 'health.unknown'],
        ['offline', 'status-badge--offline', 'health.offline'],
    ])('health=%s renders %s with label %s', (health, cls, label) => {
        const wrapper = w({health})
        expect(wrapper.find('.status-badge').classes()).toContain(cls)
        expect(wrapper.find('.status-badge__label').text()).toBe(label)
        expect(wrapper.find('.status-badge__dot').exists()).toBe(true)
    })

    it('treats a missing or garbage health value as unknown', () => {
        expect(w({}).find('.status-badge__label').text()).toBe('health.unknown')
        expect(w({health: 'bogus'}).find('.status-badge__label').text()).toBe('health.unknown')
    })
})
