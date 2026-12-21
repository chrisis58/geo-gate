<script setup lang="ts">
import { ref, onMounted, onBeforeUnmount } from 'vue'
import { X } from '@lucide/vue'
defineProps<{ title: string; wide?: boolean }>()
const emit = defineEmits<{ close: [] }>()
const el = ref<HTMLDialogElement>()
onMounted(() => el.value!.showModal())
onBeforeUnmount(() => el.value!.close())
</script>
<template>
  <dialog ref="el" :class="{ wide }" @cancel.prevent="emit('close')" :aria-label="title">
    <header>
      <h2>{{ title }}</h2>
      <button class="icon" aria-label="关闭" @click="emit('close')"><X /></button>
    </header>
    <div class="dialog-body"><slot /></div>
    <footer><slot name="actions" /></footer>
  </dialog>
</template>
