import path from 'node:path'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'
import { analyzer } from 'vite-bundle-analyzer'
import { VitePWA } from 'vite-plugin-pwa'
import sri from 'vite-plugin-sri-gen'

export default defineConfig(({ mode }) => {
    console.log('Building for mode', mode)

    // Additional plugins, which may not always be used
    const additionalPlugins = []
    const libChunkPattern = /[\\/]node_modules[\\/](svelte|date-fns)[\\/]/
    const cryptoChunkPattern =
        /[\\/]node_modules[\\/](@noble\/(curves|post-quantum)|@awasm\/noble|arraybuffer-encoding)[\\/]/

    const isProduction = mode === 'production'
    const isE2E = mode === 'e2e'
    const appVersion = process.env.BUILD_VERSION || 'canary'

    // In "analyze" mode, add the analyzer plugin
    if (mode == 'analyze') {
        additionalPlugins.push(analyzer())
    }

    // In "e2e" mode, write a marker into dist, so scripts/build-binaries.sh can refuse to release a server that embeds this build
    // The marker must stay in sync with E2E_WEB_CLIENT_MARKER in that script
    if (isE2E) {
        additionalPlugins.push({
            name: 'e2e-build-marker',
            generateBundle() {
                this.emitFile({
                    type: 'asset',
                    fileName: 'e2e-build.txt',
                    source: 'REVAULTER_E2E_WEB_CLIENT_BUILD: this web client was built for the e2e tests and must not be released\n',
                })
            },
        })
    }

    // Argon2id cost baked into the bundle at build time
    const argon2idCost = isE2E
        ? // E2E mode uses a trivially small cost to optimize test runs
          // This value MUST NOT leak into a production build
          { m: 8, t: 1, p: 1 }
        : // Production and development mode
          // These settings roughly exceed the current OWASP Argon2id guidance as of April 2026 (m=128 MiB, t=4, p=1) and aim for well over 500 ms of work on modern laptops while still being tolerable in-browser
          { m: 128 << 10, t: 4, p: 1 }

    return {
        plugins: [
            svelte(),
            tailwindcss(),
            VitePWA({
                // Keep the web app manifest, which makes the app installable, but don't cache the app in a service worker
                // The generated sw.js unregisters itself and deletes its caches, which removes the service worker that older versions installed
                selfDestroying: true,
                // Don't register a service worker, so new visitors never get one
                // Browsers check sw.js for updates on their own, so older registrations still pick up the one that unregisters itself
                injectRegister: false,
                manifest: {
                    name: 'Revaulter',
                    short_name: 'Revaulter',
                    theme_color: '#1e293b',
                    background_color: '#f8fafc',
                    display: 'standalone',
                    icons: [
                        {
                            src: 'favicon-dark.svg',
                            sizes: 'any',
                            type: 'image/svg+xml',
                        },
                        {
                            src: 'apple-touch-icon-dark.png',
                            sizes: '180x180',
                            type: 'image/png',
                        },
                    ],
                },
                devOptions: {
                    enabled: false,
                },
            }),
            sri(),
            ...additionalPlugins,
        ],
        resolve: {
            alias: {
                '$lib': path.resolve(import.meta.dirname, './src/lib'),
                '$components': path.resolve(import.meta.dirname, './src/components'),
                '$assets': path.resolve(import.meta.dirname, './src/assets'),
            },
        },
        define: {
            __ARGON2ID_COST__: JSON.stringify(argon2idCost),
            __APP_VERSION__: JSON.stringify(appVersion),
        },
        test: {
            exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
        },
        build: {
            outDir: 'dist',
            emptyOutDir: true,
            sourcemap: !isProduction,
            rolldownOptions: {
                output: {
                    entryFileNames: '[name].[hash].js',
                    chunkFileNames: '[name].[hash].js',
                    assetFileNames: '[name].[hash].[ext]',
                    codeSplitting: {
                        groups: [
                            {
                                name: 'lib',
                                test: libChunkPattern,
                            },
                            {
                                name: 'crypto',
                                test: cryptoChunkPattern,
                            },
                        ],
                    },
                },
            },
        },
        server: {
            port: 3000,
            proxy: {
                // Proxy API routes for development
                '/info': {
                    target: 'http://localhost:8080',
                    changeOrigin: true,
                },
                '/v2': {
                    target: 'http://localhost:8080',
                    changeOrigin: true,
                },
            },
        },
    }
})
