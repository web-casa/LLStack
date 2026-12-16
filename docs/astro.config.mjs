// @ts-check
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import sitemap from '@astrojs/sitemap';
import starlightUiTweaks from 'starlight-ui-tweaks';

export default defineConfig({
	site: 'https://www.llstack.com',
	integrations: [
		sitemap({
			i18n: {
				defaultLocale: 'zh-CN',
				locales: {
					'zh-CN': 'zh-CN',
					en: 'en',
				},
			},
			changefreq: 'weekly',
			priority: 0.7,
			lastmod: new Date(),
			serialize(item) {
				// Add hreflang="x-default" pointing at the English URL so
				// users whose browser language is neither zh-CN nor en
				// (e.g. ja/fr/es/ar) land on the English page instead of
				// Google's guess.
				if (item.links) {
					const enLink = item.links.find((l) => l.lang === 'en');
					if (enLink && !item.links.some((l) => l.lang === 'x-default')) {
						item.links.push({ lang: 'x-default', url: enLink.url });
					}
				}
				return item;
			},
		}),
		starlight({
			title: {
				'zh-CN': 'LLStack',
				en: 'LLStack',
			},
			description: 'Open-source server management panel powered by LiteHttpd',
			logo: {
				light: './src/assets/logo-light.svg',
				dark: './src/assets/logo-dark.svg',
				replacesTitle: true,
			},
			defaultLocale: 'root',
			locales: {
				root: {
					label: '简体中文',
					lang: 'zh-CN',
				},
				en: {
					label: 'English',
					lang: 'en',
				},
			},
			social: [
				{ icon: 'github', label: 'GitHub', href: 'https://github.com/web-casa/LLStack' },
			],
			editLink: {
				baseUrl: 'https://github.com/web-casa/LLStack/edit/v2/docs/',
			},
			customCss: ['./src/styles/custom.css'],
			head: [
				{
					tag: 'script',
					content: `(function(){
						var t = localStorage.getItem('starlight-theme');
						if (!t) t = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
						document.documentElement.dataset.theme = t;
					})();`,
				},
				{
					tag: 'meta',
					attrs: { property: 'og:image', content: 'https://www.llstack.com/og-image.svg' },
				},
			],
			lastUpdated: true,
			plugins: [
				starlightUiTweaks({
					// Root locale = Chinese (default)
					navbarLinks: [
						{ label: 'IT 管理员', href: '/guide/for-admins/' },
						{ label: '站点用户', href: '/guide/for-users/' },
						{ label: '独立开发者', href: '/guide/for-developers/' },
						{ label: '查看演示', href: 'https://demo.llstack.com' },
					],
					footer: {
						showSocialIcons: true,
						copyright: 'LLStack. All rights reserved.',
						firstColumn: {
							title: '产品',
							links: [
								{ label: '功能特性', href: '/#features' },
								{ label: '更新日志', href: '/reference/changelog/' },
								{ label: 'API 参考', href: '/reference/api/' },
							],
						},
						secondColumn: {
							title: '文档',
							links: [
								{ label: '安装指南', href: '/guide/getting-started/' },
								{ label: '站点管理', href: '/guide/sites/' },
								{ label: 'WordPress', href: '/guide/wordpress/' },
							],
						},
						thirdColumn: {
							title: '支持',
							links: [
								{ label: '故障排查', href: '/reference/troubleshooting/' },
								{ label: 'GitHub Issues', href: 'https://github.com/web-casa/LLStack/issues' },
							],
						},
						fourthColumn: {
							title: '相关项目',
							links: [
								{ label: 'LiteHttpd', href: 'https://litehttpd.com' },
								{ label: 'OpenLiteSpeed', href: 'https://openlitespeed.org' },
							],
						},
					},
					// English locale override
					locales: {
						en: {
							navbarLinks: [
								{ label: 'IT Admin', href: '/en/guide/for-admins/' },
								{ label: 'Site User', href: '/en/guide/for-users/' },
								{ label: 'Developer', href: '/en/guide/for-developers/' },
								{ label: 'Live Demo', href: 'https://demo.llstack.com' },
							],
							footer: {
								copyright: 'LLStack. All rights reserved.',
								firstColumn: {
									title: 'Product',
									links: [
										{ label: 'Features', href: '/en/#features' },
										{ label: 'Changelog', href: '/en/reference/changelog/' },
										{ label: 'API Reference', href: '/en/reference/api/' },
									],
								},
								secondColumn: {
									title: 'Documentation',
									links: [
										{ label: 'Installation', href: '/en/guide/getting-started/' },
										{ label: 'Site Management', href: '/en/guide/sites/' },
										{ label: 'WordPress', href: '/en/guide/wordpress/' },
									],
								},
								thirdColumn: {
									title: 'Support',
									links: [
										{ label: 'Troubleshooting', href: '/en/reference/troubleshooting/' },
										{ label: 'GitHub Issues', href: 'https://github.com/web-casa/LLStack/issues' },
									],
								},
								fourthColumn: {
									title: 'Related',
									links: [
										{ label: 'LiteHttpd', href: 'https://litehttpd.com' },
										{ label: 'OpenLiteSpeed', href: 'https://openlitespeed.org' },
									],
								},
							},
						},
					},
				}),
			],
			sidebar: [
				{
					label: 'By Role',
					translations: { 'zh-CN': '按角色' },
					items: [
						{ slug: 'guide/for-admins', label: 'IT Admin Guide', translations: { 'zh-CN': 'IT 管理员指南' } },
						{ slug: 'guide/for-users', label: 'Site User Guide', translations: { 'zh-CN': '站点用户指南' } },
						{ slug: 'guide/for-developers', label: 'Developer Guide', translations: { 'zh-CN': '独立开发者指南' } },
					],
				},
				{
					label: 'Guide',
					translations: { 'zh-CN': '使用指南' },
					items: [
						{ slug: 'guide/getting-started', label: 'Getting Started', translations: { 'zh-CN': '快速开始' } },
						{ slug: 'guide/installation', label: 'Installation', translations: { 'zh-CN': '安装部署' } },
						{ slug: 'guide/sites', label: 'Site Management', translations: { 'zh-CN': '站点管理' } },
						{ slug: 'guide/php', label: 'PHP Management', translations: { 'zh-CN': 'PHP 管理' } },
						{ slug: 'guide/databases', label: 'Database Management', translations: { 'zh-CN': '数据库管理' } },
						{ slug: 'guide/wordpress', label: 'WordPress Toolkit', translations: { 'zh-CN': 'WordPress 工具箱' } },
						{ slug: 'guide/ssl', label: 'SSL Certificates', translations: { 'zh-CN': 'SSL 证书' } },
						{ slug: 'guide/backup', label: 'Backup & Restore', translations: { 'zh-CN': '备份与恢复' } },
						{ slug: 'guide/security', label: 'Security', translations: { 'zh-CN': '安全防护' } },
						{ slug: 'guide/monitoring', label: 'Monitoring', translations: { 'zh-CN': '监控' } },
						{ slug: 'guide/litehttpd', label: 'LiteHttpd', translations: { 'zh-CN': 'LiteHttpd 引擎' } },
						{ slug: 'guide/migration', label: 'Migration', translations: { 'zh-CN': '迁移指南' } },
					],
				},
				{
					label: 'Reference',
					translations: { 'zh-CN': '参考' },
					items: [
						{ slug: 'reference/compatibility', label: 'Compatibility Matrix', translations: { 'zh-CN': '兼容性矩阵' } },
						{ slug: 'reference/api', label: 'API Reference', translations: { 'zh-CN': 'API 参考' } },
						{ slug: 'reference/cli', label: 'CLI Reference', translations: { 'zh-CN': '命令行参考' } },
						{ slug: 'reference/faq', label: 'FAQ', translations: { 'zh-CN': '常见问题' } },
						{ slug: 'reference/troubleshooting', label: 'Troubleshooting', translations: { 'zh-CN': '故障排查' } },
						{ slug: 'reference/changelog', label: 'Changelog', translations: { 'zh-CN': '更新日志' } },
						{ slug: 'reference/friends', label: 'Friends', translations: { 'zh-CN': '友情链接' } },
					],
				},
			],
		}),
	],
});
