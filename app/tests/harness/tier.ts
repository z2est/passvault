import '@passvault/ui/base.css';
import { startTheme } from '@passvault/ui';
import { mount } from 'svelte';
import TierRoot from './TierRoot.svelte';

const target = document.getElementById('app');
if (target === null) throw new Error('app root missing');
startTheme('system');
export default mount(TierRoot, { target });
