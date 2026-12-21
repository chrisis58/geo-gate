<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { Search, ChevronRight, X } from '@lucide/vue'
import { matchesArea, provinces } from './areas'
import type { Region } from './policy'
const model = defineModel<Region[]>({ required: true })
const q = ref('')
const current = ref(model.value[0]?.province || '浙江省')
const provinceList = ref<HTMLElement>()
onMounted(() => {
  const list = provinceList.value
  const chosen = list?.querySelector<HTMLElement>('.chosen')
  if (list && chosen) list.scrollTop = chosen.offsetTop - 55
})
const filtered = computed(() =>
  provinces
    .map((p) => ({
      ...p,
      cities: matchesArea(p.name, q.value.trim())
        ? p.cities
        : p.cities.filter((c) => matchesArea(c, q.value.trim())),
    }))
    .filter((p) => p.cities.length),
)
const focus = computed(() => filtered.value.find((p) => p.name === current.value) ?? filtered.value[0])
function selected(name: string) {
  return model.value.find((p) => p.province === name)
}
function toggle(name: string, city?: string) {
  const prev = selected(name)
  const other = model.value.filter((g) => g.province !== name)
  if (!city || name === city) {
    model.value = prev?.all_cities ? other : [...other, { province: name, all_cities: true }]
    return
  }
  const old = prev?.all_cities ? provinces.find((p) => p.name === name)!.cities : (prev?.cities ?? [])
  const cities = old.includes(city) ? old.filter((c) => c !== city) : [...old, city]
  model.value = cities.length ? [...other, { province: name, cities }] : other
}
</script>
<template>
  <div class="regions">
    <div class="search">
      <Search /><input
        placeholder="搜索省市名称或拼音"
        v-model="q"
        aria-label="搜索省市"
        type="search"
      />
    </div>
    <div class="split" v-if="focus">
      <div class="provinces" ref="provinceList">
        <button
          v-for="p in filtered"
          :key="p.id"
          :class="{ chosen: p.name === focus.name }"
          @click="current = p.name"
        >
          {{ p.name }}<i v-if="selected(p.name)"></i><ChevronRight />
        </button>
      </div>
      <div class="cities">
        <label class="all"
          ><input
            type="checkbox"
            :checked="!!selected(focus.name)?.all_cities"
            :indeterminate="!!selected(focus.name)?.cities?.length"
            @change="toggle(focus.name)"
          />
          {{ focus.cities[0] === focus.name ? focus.name : '整个' + focus.name }}</label
        >
        <template v-if="focus.cities[0] !== focus.name">
          <label v-for="city in focus.cities" :key="city"
            ><input
              type="checkbox"
              :checked="
                selected(focus.name)?.all_cities || !!selected(focus.name)?.cities?.includes(city)
              "
              @change="toggle(focus.name, city)"
            />{{ city }}</label
          >
        </template>
      </div>
    </div>
    <div v-else class="hint">未找到匹配的省市</div>
    <div class="selection">
      <span v-if="!model.length" class="muted">尚未选择地区</span>
      <template v-for="g in model" :key="g.province">
        <button
          v-for="c in g.cities ?? [g.province]"
          :key="c"
          @click="toggle(g.province, g.all_cities ? undefined : c)"
          :aria-label="'移除' + c"
        >
          {{ c }}<X />
        </button>
      </template>
      <button v-if="model.length" class="link" @click="model = []">清空</button>
    </div>
  </div>
</template>
