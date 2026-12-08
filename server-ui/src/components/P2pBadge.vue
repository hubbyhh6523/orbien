<script setup lang="ts">
import {computed} from 'vue'
import StatusBadge, {type StatusType} from './StatusBadge.vue'
import {useLocale} from '@/composables/useLocale'
import type {P2pVisitorState} from '@/types/api'

// #7 slice 4: P2P visitor state badge. Reuses StatusBadge:
// direct green, negotiating amber, relay blue (working, just
// not direct), failed red. Unknown values render as negotiating
// rather than crashing on a newer server's state.
const props = withDefaults(
    defineProps<{
        state?: P2pVisitorState | string
        rttMs?: number
    }>(),
    {state: 'negotiating'},
)

const {t} = useLocale()

const normalized = computed<P2pVisitorState>(() => {
    switch (props.state) {
        case 'direct':
        case 'relay':
        case 'failed':
        case 'negotiating':
            return props.state
        default:
            return 'negotiating'
    }
})

const badgeStatus = computed<StatusType>(() => {
    switch (normalized.value) {
        case 'direct':
            return 'online'
        case 'relay':
            return 'info'
        case 'failed':
            return 'error'
        default:
            return 'pending'
    }
})

const label = computed(() => {
    const base = t(`p2p.${normalized.value}`)
    if (normalized.value === 'direct' && props.rttMs != null) {
        return `${base} · ${props.rttMs.toFixed(1)} ms`
    }
    return base
})
</script>

<template>
  <StatusBadge :status="badgeStatus" :label="label" size="sm" dot/>
</template>
