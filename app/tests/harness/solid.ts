// 토큰 색 하나로 창 전체를 칠합니다. ?token=--bg처럼 design/tokens.css의 변수 이름을 받습니다.
import '@passvault/ui/base.css';
import { startTheme } from '@passvault/ui';

startTheme('system');
const token = new URLSearchParams(location.search).get('token') ?? '';
if (!/^--[a-z0-9-]+$/.test(token)) throw new Error(`토큰 이름이 아닙니다: ${token}`);
document.documentElement.style.background = `var(${token})`;
document.body.style.cssText = `margin:0;height:100vh;background:var(${token})`;
