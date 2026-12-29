<script>
	import '../app.css';
	import TrayStatus from '#lib/TrayStatus.svelte';
	import { getCurrentWindow } from '@tauri-apps/api/window';

	let { children } = $props();

	// TRAY-STATUS: the tray left-click popup is this same SPA loaded in a
	// second, tiny always-on-top window. It renders the compact status view
	// instead of the full dashboard — the page below never mounts (no
	// polling, no dialogs), so the popup stays as light as the window.
	const isTrayWindow = (() => {
		try {
			return getCurrentWindow().label === 'tray-status';
		} catch {
			return false; // not a Tauri webview (web dashboard / demo)
		}
	})();
</script>

{#if isTrayWindow}
	<TrayStatus />
{:else}
	{@render children()}
{/if}
