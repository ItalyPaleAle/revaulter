import path from 'node:path'
import { svelte } from '@sveltejs/vite-plugin-svelte'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig, type Plugin } from 'vite'
import { analyzer } from 'vite-bundle-analyzer'
import { VitePWA } from 'vite-plugin-pwa'
import sri from 'vite-plugin-sri-gen'

const devServerBackend = 'http://localhost:8080'

export default defineConfig(({ mode }) => {
    console.log('Building for mode', mode)

    // Additional plugins, which may not always be used
    const additionalPlugins = []
    const libChunkPattern = /[\\/]node_modules[\\/](svelte|svelte-spa-router|regexparam|date-fns)[\\/]/
    const cryptoChunkPattern =
        /[\\/]node_modules[\\/](@noble\/(curves|post-quantum)|@awasm\/noble|arraybuffer-encoding)[\\/]/

    const isProduction = mode === 'production'
    const isE2E = mode === 'e2e'
    const appVersion = process.env.BUILD_VERSION || 'canary'

    // In "analyze" mode, add the analyzer plugin
    if (mode == 'analyze') {
        additionalPlugins.push(analyzer())
    }

    // Emit a marker file so scripts/build-binaries.sh rejects e2e builds (must match E2E_WEB_CLIENT_MARKER)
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

    // Set DEV_LATEST_VERSION (e.g. v3.0.0) in dev to simulate an available update using GitHub's release notes
    const latestVersion = process.env.DEV_LATEST_VERSION
    if (latestVersion) {
        additionalPlugins.push(devLatestVersion(latestVersion))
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
                // Keep the installable web manifest, and generate a self-unregistering sw.js to clear legacy service workers
                selfDestroying: true,
                // Skip registration for new visitors; browsers with an older sw.js still poll it for updates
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
                    target: devServerBackend,
                    changeOrigin: true,
                },
                '/v2': {
                    target: devServerBackend,
                    changeOrigin: true,
                },
            },
        },
    }
})

// Dev-only Vite plugin that injects simulated update-check fields into /info and /v2/api/latest-version
function devLatestVersion(latestVersion: string): Plugin {
    type GitHubRelease = { body?: string; html_url?: string }
    let release: Promise<GitHubRelease | undefined> | undefined
    const getRelease = () => {
        release ??= fetch(
            `https://api.github.com/repos/ItalyPaleAle/revaulter/releases/tags/${encodeURIComponent(latestVersion)}`,
            { headers: { Accept: 'application/vnd.github+json' } }
        )
            .then(async (res) => {
                if (!res.ok) {
                    throw new Error(`response has status code ${res.status}`)
                }
                return (await res.json()) as GitHubRelease
            })
            .catch((err) => {
                console.warn(`Failed to load the release notes of ${latestVersion} from GitHub:`, err)
                return undefined
            })
        return release
    }

    const overrides: Record<string, () => Promise<Record<string, unknown>>> = {
        '/info': async () => ({ latestVersion, updateAvailable: true }),
        '/v2/api/latest-version': async () => {
            const release = await getRelease()
            return {
                latestVersion,
                updateAvailable: true,
                releaseNotes: release?.body,
                releaseNotesUrl: release?.html_url,
            }
        },
    }

    return {
        name: 'dev-latest-version',
        apply: 'serve',
        configureServer(server) {
            // Runs before Vite's proxy middleware
            server.middlewares.use(async (req, res, next) => {
                const override = req.method === 'GET' && req.url ? overrides[req.url] : undefined
                if (!override) {
                    next()
                    return
                }

                try {
                    // Forward the session cookie so auth checks still apply
                    const upstream = await fetch(`${devServerBackend}${req.url}`, {
                        headers: { cookie: req.headers.cookie ?? '' },
                    })
                    res.statusCode = upstream.status
                    res.setHeader('Content-Type', upstream.headers.get('content-type') ?? 'application/json')
                    if (!upstream.ok) {
                        res.end(await upstream.text())
                        return
                    }

                    const body = await upstream.json()
                    res.end(JSON.stringify({ ...body, ...(await override()) }))
                } catch (err) {
                    next(err)
                }
            })
        },
    }
}
