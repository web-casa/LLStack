<template>
  <img
    :src="iconSrc"
    :alt="alt || name"
    :width="size"
    :height="size"
    class="fluent-icon"
    :style="{ width: `${size}px`, height: `${size}px` }"
    decoding="async"
  />
</template>

<script setup>
import { computed } from 'vue'
import alertsIcon from '../assets/fluent/alerts.webp'
import backupIcon from '../assets/fluent/backup.webp'
import databaseIcon from '../assets/fluent/database.webp'
import domainsIcon from '../assets/fluent/domains.webp'
import filesIcon from '../assets/fluent/files.webp'
import litehttpdIcon from '../assets/fluent/litehttpd.webp'
import phpIcon from '../assets/fluent/php.webp'
import quotaIcon from '../assets/fluent/quota.webp'
import sslIcon from '../assets/fluent/ssl.webp'
import terminalIcon from '../assets/fluent/terminal.webp'
import valkeyIcon from '../assets/fluent/valkey.webp'
import wordpressIcon from '../assets/fluent/wordpress.webp'

const ICONS = {
  alerts: alertsIcon,
  backup: backupIcon,
  database: databaseIcon,
  domains: domainsIcon,
  files: filesIcon,
  litehttpd: litehttpdIcon,
  php: phpIcon,
  quota: quotaIcon,
  ssl: sslIcon,
  terminal: terminalIcon,
  valkey: valkeyIcon,
  wordpress: wordpressIcon,
}

const props = defineProps({
  name: {
    type: String,
    required: true,
  },
  size: {
    type: [Number, String],
    default: 32,
  },
  alt: {
    type: String,
    default: '',
  },
})

const iconSrc = computed(() => ICONS[props.name] || domainsIcon)
</script>

<style scoped>
.fluent-icon {
  display: inline-block;
  flex-shrink: 0;
  object-fit: contain;
  user-select: none;
  -webkit-user-drag: none;
}
</style>
