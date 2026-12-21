import { areaList } from '@vant/area-data'
import { pinyin } from 'pinyin-pro'

const entries = Object.entries
// Vant 将部分省直辖县级市归为一组，展开为可选择的行政区。
export const provinces = entries(areaList.province_list)
  .filter(([id]) => Number(id) < 710000)
  .map(([id, name]) => {
    const cities = ['110000', '120000', '310000', '500000'].includes(id)
      ? [name]
      : entries(areaList.city_list)
          .filter(([k]) => k.startsWith(id.slice(0, 2)))
          .flatMap(([k, label]) =>
            label.includes('直辖')
              ? entries(areaList.county_list)
                  .filter(([n]) => n.startsWith(k.slice(0, 4)))
                  .map(([, n]) => n)
              : [label],
          )
    return { id, name, cities }
  })

export const byProvince = new Map(provinces.map((p) => [p.name, p.cities]))
const cache = new Map<string, string>()
export function matchesArea(name: string, query: string) {
  if (name.includes(query)) return true
  if (!cache.has(name)) {
    const words = pinyin(name, { toneType: 'none', type: 'array' })
    cache.set(name, words.join('') + ' ' + words.map((w) => w[0]).join(''))
  }
  return cache.get(name)!.includes(query.toLowerCase())
}
