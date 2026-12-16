<template>
  <span class="ll-brand-mark" :class="{ 'is-compact': compact }">
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      :width="size"
      :height="size"
      class="ll-brand-svg"
      aria-hidden="true"
    >
      <path d="M15.5 11h10L19 44h13.5l-2.2 10H6.5L15.5 11Z" class="pillar-1" />
      <path d="M35.5 11h10L39 44h16.5l-2.2 10H26.5l9-43Z" class="pillar-2" />
    </svg>
    <span v-if="showWordmark" class="ll-brand-text">
      <span class="ll-wordmark">LLSTACK</span>
      <span v-if="badge" class="ll-version-tag">{{ badge }}</span>
    </span>
  </span>
</template>

<script setup>
defineProps({
  size: { type: [Number, String], default: 20 },
  showWordmark: { type: Boolean, default: true },
  compact: { type: Boolean, default: false },
  badge: { type: String, default: '' },
})
</script>

<style scoped>
.ll-brand-mark {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  color: var(--ink);
  user-select: none;
}
.ll-brand-svg {
  display: block;
  flex-shrink: 0;
}
.pillar-1 {
  fill: var(--brand-p1);
  transition: fill var(--t-fast) var(--ease-swiss);
}
.pillar-2 {
  fill: var(--brand-p2);
  transition: fill var(--t-fast) var(--ease-swiss);
}
.ll-brand-text {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
}
.ll-wordmark {
  font-family: var(--font-sans);
  font-size: 14px;
  font-weight: 800;
  letter-spacing: 0.04em;
  line-height: 1;
  color: var(--ink);
}
.ll-version-tag {
  font-family: var(--font-mono);
  font-size: 10px;
  font-weight: 600;
  letter-spacing: 0.04em;
  color: var(--muted);
  padding: 2px 5px;
  border: 1px solid var(--border);
  border-radius: 4px;
  line-height: 1;
}
</style>
