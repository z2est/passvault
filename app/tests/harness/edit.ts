// 편집 화면만 상세 영역 크기(760×900)에 띄웁니다(테스트 전용, 앱 번들 밖). 항목은 editCases.ts에서 만들고,
// 넓음 구간으로 그립니다. ?case=login|env|note|file. 실제 배치(목록 옆 상세 열)의 깨짐 검사는
// app.html의 ?edit=로 봅니다.
import '@passvault/ui/base.css';
import { startTheme } from '@passvault/ui';
import { mount } from 'svelte';
import { preferredLocale } from '../../src/lib/locale';
import EditPage from './EditPage.svelte';
import { isEditCase } from './editCases';

const target = document.getElementById('app');
if (target === null) throw new Error('app root missing');

const params = new URLSearchParams(location.search);
const editCase = params.get('case') ?? 'login';
if (!isEditCase(editCase)) throw new Error(`알 수 없는 case 값: ${editCase}`);

startTheme('system');
const locale = preferredLocale(navigator.languages);
document.documentElement.lang = locale;

export default mount(EditPage, { target, props: { locale, editCase } });
