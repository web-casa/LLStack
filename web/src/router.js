import { createRouter, createWebHashHistory, createWebHistory } from 'vue-router'
import { useAuth } from './stores/auth'

const routes = [
  { path: '/login', component: () => import('./views/Login.vue'), meta: { public: true } },
  { path: '/', component: () => import('./views/Dashboard.vue') },
  { path: '/whm', component: () => import('./views/WhmDirectory.vue'), meta: { admin: true } },
  { path: '/sites', component: () => import('./views/Sites.vue') },
  { path: '/files', component: () => import('./views/FileManager.vue') },
  { path: '/databases', component: () => import('./views/Databases.vue') },
  { path: '/ssl', component: () => import('./views/SSL.vue') },
  { path: '/sftp', component: () => import('./views/SFTP.vue') },
  { path: '/cron', component: () => import('./views/Cron.vue') },
  { path: '/security', component: () => import('./views/Security.vue') },
  { path: '/litehttpd', component: () => import('./views/LiteHttpd.vue') },
  { path: '/wordpress', component: () => import('./views/WordPress.vue') },
  { path: '/optimizer', component: () => import('./views/Optimizer.vue'), meta: { admin: true } },
  { path: '/terminal', component: () => import('./views/Terminal.vue'), meta: { admin: true } },
  { path: '/logs', component: () => import('./views/Logs.vue') },
  { path: '/backups', component: () => import('./views/Backups.vue') },
  { path: '/cloudflare', component: () => import('./views/Cloudflare.vue') },
  { path: '/drift', component: () => import('./views/Drift.vue'), meta: { admin: true } },
  { path: '/audit', component: () => import('./views/AuditJobs.vue'), meta: { admin: true } },
  { path: '/advisor', component: () => import('./views/Advisor.vue'), meta: { admin: true } },
  { path: '/plans', component: () => import('./views/Plans.vue'), meta: { admin: true } },
  { path: '/alerts', component: () => import('./views/Alerts.vue'), meta: { admin: true } },
  { path: '/mcp-hub', component: () => import('./views/MCPHub.vue'), meta: { admin: true } },
  { path: '/migrate', component: () => import('./views/MigrateV1.vue'), meta: { admin: true } },
  { path: '/settings', component: () => import('./views/Settings.vue') },
  { path: '/server/dashboard', component: () => import('./views/ServerDashboard.vue'), meta: { admin: true } },
  { path: '/sites/:id/dashboard', component: () => import('./views/SiteDashboard.vue') },
  { path: '/sites/:id/hosting', component: () => import('./views/SiteHosting.vue') },
  { path: '/sites/:id/git', component: () => import('./views/GitDeploy.vue') },
  { path: '/sites/:id/nodejs', component: () => import('./views/Nodejs.vue') },
  { path: '/sites/:id/staging', component: () => import('./views/Staging.vue') },
  { path: '/sites/:id/cloudflare', component: () => import('./views/Cloudflare.vue') },
  { path: '/users', component: () => import('./views/Users.vue'), meta: { admin: true } },
  { path: '/sites/:id/cdn', component: () => import('./views/CDN.vue') },
  { path: '/:pathMatch(.*)*', redirect: '/' },
]

const router = createRouter({
  history: import.meta.env.VITE_DEMO_MODE === 'true' ? createWebHashHistory() : createWebHistory(),
  routes,
})

router.beforeEach(async (to) => {
  const auth = useAuth()
  if (to.meta.public) return true
  if (!auth.user || !auth.user.role) {
    try {
      await auth.me()
    } catch {
      return '/login'
    }
  }
  if (to.meta.admin && auth.user?.role !== 'admin') {
    return '/'
  }
  return true
})

router.onError((error, to) => {
  if (
    error?.message?.includes('Failed to fetch dynamically imported module') ||
    error?.message?.includes('Importing a module script failed') ||
    error?.message?.includes('Strict MIME type checking')
  ) {
    const target = to?.fullPath || '/'
    if (import.meta.env.VITE_DEMO_MODE === 'true') {
      window.location.hash = '#' + (target.startsWith('/') ? target : '/' + target)
      window.location.reload()
    } else {
      window.location.href = target
    }
  }
})

export default router
