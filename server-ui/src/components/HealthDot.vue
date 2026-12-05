<script setup lang="ts">
import {computed} from 'vue'
import StatusBadge from '@/components/StatusBadge.vue'
import type {StatusType} from '@/components/StatusBadge.vue'
import {useLocale} from '@/composables/useLocale'
import type {HealthState} from '@/types/api'

// #4: backend health dot for a tunnel card. Reuses StatusBadge so the
// colors stay consistent with the presence badge next to it:
// healthy green, unhealthy red, unknown grey, offline grey.
const props = withDefaults(
    defineProps<{
        health?: HealthState | string
    }>(),
    {
        health: 'unknown',
    },
)

const {t} = useLocale()

const normalized = computed((): HealthState => {
    switch (props.health) {
        case 'healthy':
        case 'unhealthy':
        case 'offline':
            return props.health
        default:
            return 'unknown'
    }
})

const badgeStatus = computed((): StatusType => {
    switch (normalized.value) {
        case 'healthy':
            return 'online'
        case 'unhealthy':
            return 'error'
        case 'offline':
            return 'offline'
        default:
            return 'pending'
    }
})

const label = computed(() => t(`health.${normalized.value}`))
</script>

<template>
  <StatusBadge :status="badgeStatus" :label="label" dot />
</template>
