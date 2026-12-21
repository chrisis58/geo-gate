import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import { viteSingleFile } from 'vite-plugin-singlefile'
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'

// 离线分发时随 HTML 保留项目和运行时依赖的许可声明。
const notices = [
  'vue',
  '@lucide/vue',
  '@vant/area-data',
  'pinyin-pro',
  'ajv',
  'fast-deep-equal',
  'fast-uri',
  'json-schema-traverse',
  'require-from-string',
]
  .map((name) => {
    const dir = resolve('node_modules', name)
    const file = readdirSync(dir).find((file) => /^licen[sc]e(\.\w+)?$/i.test(file))!
    return name + '\n' + readFileSync(resolve(dir, file), 'utf8')
  })
  .join('\n\n')

export default defineConfig({
  base: './',
  plugins: [
    vue(),
    viteSingleFile(),
    {
      name: 'license-notices',
      apply: 'build',
      transformIndexHtml() {
        return [
          {
            tag: 'script',
            attrs: { type: 'text/plain', id: 'geogate-license' },
            children: readFileSync(resolve('../LICENSE'), 'utf8'),
            injectTo: 'body',
          },
          {
            tag: 'script',
            attrs: { type: 'text/plain', id: 'third-party-notices' },
            children: notices,
            injectTo: 'body',
          },
        ]
      },
    },
  ],
  server: { fs: { allow: ['.', '../schemas', '../examples/policy.json'] } },
  build: { target: 'es2022', reportCompressedSize: true },
})
