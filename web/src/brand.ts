import { ref } from 'vue'

export const customPanelLogo = ref('')

export function setCustomPanelLogo(logo?: string) {
  const clean = (logo || '').trim()
  customPanelLogo.value = clean
  syncBrowserFavicon(clean)
}

function syncBrowserFavicon(logoSrc: string) {
  if (typeof document === 'undefined') return
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
  if (!link) {
    link = document.createElement('link')
    link.rel = 'icon'
    document.head.appendChild(link)
  }
  if (!logoSrc) {
    link.type = 'image/svg+xml'
    link.href = './favicon.svg'
    return
  }
  if (logoSrc.startsWith('data:image/')) {
    const semi = logoSrc.indexOf(';')
    if (semi > 5) {
      link.type = logoSrc.slice(5, semi)
    } else {
      link.removeAttribute('type')
    }
  } else {
    link.removeAttribute('type')
  }
  link.href = logoSrc
}
