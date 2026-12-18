// 앱이 도는 OS입니다. 흔적 정리 안내의 "메모장 탭" 줄은 Windows에서만 보입니다.
// WebView2의 사용자 에이전트에 "Windows"가 들어 있습니다. 시각 테스트는 하네스가 ?platform=windows로 사용자 에이전트를 바꿉니다.

export function isWindows(userAgent: string = navigator.userAgent): boolean {
  return userAgent.includes('Windows');
}
