// 깨짐 검사의 시험용 화면입니다. ?case=로 어떤 깨짐을 넣을지 고릅니다. clean은 깨짐이 없는 대조군입니다.
// 외부 요청 시험: ?case=network는 외부 주소를 부릅니다(network.pw.ts).
import '@passvault/ui/base.css';

const cases: Record<string, string> = {
  clean: `<p style="font-size: 14px">문구가 잘 들어가는 화면입니다.</p>
    <button style="min-width: 44px; min-height: 44px">확인</button>`,
  overflow: `<div style="width: 900px; height: 40px; font-size: 14px">창보다 넓은 상자입니다.</div>`,
  clipped: `<div style="width: 80px; height: 20px; overflow: hidden; white-space: nowrap; font-size: 14px">
      잘려서 끝까지 보이지 않는 긴 문구입니다.</div>`,
  'small-font': `<p style="font-size: 11px">11px 글자입니다.</p>`,
  'small-target': `<button style="width: 40px; height: 40px">x</button>`,
  // 문서는 넘치지 않지만(루트가 overflow: hidden) 안에서 넘쳐 잘리는 글자 없는 상자.
  'hidden-root': `<div style="height: 200px; overflow: hidden"><div style="width: 700px; height: 40px"></div></div>`,
  // 글자 없는 아이콘 버튼이 overflow: hidden 상자 밖으로 잘림.
  'clipped-icon-button': `<div style="width: 60px; height: 60px; overflow: hidden">
      <button type="button" aria-label="닫기" style="position: relative; left: 40px; width: 44px; height: 44px"></button></div>`,
  'small-input': `<input value="값" aria-label="값" style="font-size: 10px; min-height: 44px" />`,
  'small-placeholder': `<style>input.ph::placeholder { font-size: 10px }</style>
    <input class="ph" placeholder="안내" aria-label="안내" style="font-size: 16px; min-height: 44px" />`,
  'scroll-x': `<div style="width: 300px; overflow-x: auto"><div style="width: 900px; height: 20px"></div></div>`,
  // 스크롤 영역 안에서 넓은 것은 넘침이 아닙니다(대조군).
  'scroll-y': `<div style="width: 300px; height: 40px; overflow-y: auto"><div style="width: 200px; height: 400px"></div></div>`,
  'blurry-image': `<img alt="" id="blurry" style="width: 300px; height: 300px" />`,
  network: `<p>외부 요청 시험</p>`,
  websocket: `<p>WebSocket 시험</p>`,
};

const params = new URLSearchParams(location.search);
const name = params.get('case') ?? 'clean';
const html = cases[name];
if (html === undefined) throw new Error(`알 수 없는 case: ${name}`);
const target = document.getElementById('app');
if (target === null) throw new Error('app root missing');
target.innerHTML = html;

if (name === 'blurry-image') {
  // 10×10 원본을 300px로 그립니다(data: 주소라 네트워크를 쓰지 않습니다).
  const canvas = document.createElement('canvas');
  canvas.width = 10;
  canvas.height = 10;
  (document.getElementById('blurry') as HTMLImageElement).src = canvas.toDataURL('image/png');
}

if (name === 'websocket') {
  // WebSocket도 route가 보지 못하므로 routeWebSocket이 막아 기록해야 합니다(network.pw.ts).
  new WebSocket('wss://ws-probe.invalid/').addEventListener('error', () => undefined);
}

if (name === 'network') {
  // 가로채지 못한 외부 요청은 막히고, 테스트가 끝날 때 실패로 드러나야 합니다.
  fetch('https://example.com/passvault-network-probe').catch(() => undefined);
}
