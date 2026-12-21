<template>
  <div class="local-art" aria-hidden="true">
    <svg viewBox="0 0 200 96" fill="none">
      <defs>
        <linearGradient id="line" x2="1" y2="0">
          <stop stop-color="#77acff" stop-opacity="0" />
          <stop offset=".42" stop-color="#76a8ff" />
          <stop offset="1" stop-color="#a7caff" />
        </linearGradient>
        <linearGradient id="pin" x1="0" y1="0" x2="1" y2="1">
          <stop stop-color="#83b5ff" />
          <stop offset="1" stop-color="#2565ef" />
        </linearGradient>
      </defs>
      <g stroke="url(#line)" stroke-width=".75">
        <path
          v-for="i in 19"
          :key="i"
          :opacity="0.28 + i * 0.019"
          :d="
            'M-12 ' +
            (32 + i * 3.65) +
            ' Q 28 ' +
            (6 + i * 4.2) +
            ' 73 ' +
            (44 + i * 1.8) +
            ' T 147 ' +
            (39 + i * 2.6) +
            ' T 224 ' +
            (30 + i * 3.1)
          "
        />
      </g>
      <g stroke="#8fb9ff">
        <ellipse cx="128" cy="61" rx="32" ry="10" opacity=".42" />
        <ellipse cx="128" cy="61" rx="20" ry="6" fill="#dfedff" />
      </g>
      <path
        d="M128 59C118 48 110 39 110 30a18 18 0 1 1 36 0c0 9-8 18-18 29Z"
        fill="url(#pin)"
        stroke="white"
        stroke-width="2.5"
      />
      <circle cx="128" cy="30" r="6.5" fill="white" />
      <path d="M44 42 Q72 -1 108 29" stroke="#8bb9fa" stroke-dasharray="3 3" />
      <circle cx="44" cy="42" r="3.5" fill="#73aafa" stroke="white" />
    </svg>
  </div>
</template>
