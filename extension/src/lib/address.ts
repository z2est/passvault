// 앱이 돌려준 주소를 화면에 적는 모양으로 바꿉니다. 매칭 판단은 앱이 했고, 여기서는 표시만 정합니다.
import type { Item, SavedAddress, Site } from '../protocol.gen';

type Address = Site | SavedAddress;

/** 맨 위 주소입니다. 등록 도메인 앞부분(muted)과 굵게 적는 부분으로 나눕니다. */
interface SiteLabel {
  prefix: string;
  strong: string;
}

/** 등록 도메인이 없는 주소(IP, localhost)는 호스트와 포트를 적습니다. */
function hostAndPort(address: Address): string {
  return address.port === null ? address.host : `${address.host}:${address.port}`;
}

export function siteLabel(site: Site): SiteLabel {
  const { host, registrable } = site;
  if (registrable !== null && registrable !== '' && host.endsWith(registrable)) {
    return { prefix: host.slice(0, host.length - registrable.length), strong: registrable };
  }
  return { prefix: '', strong: hostAndPort(site) };
}

/** 경고 문장에 넣는 주소입니다. 등록 도메인이 있으면 그것, 없으면 호스트와 포트입니다. */
function shortAddress(address: Address): string {
  return address.registrable ?? hostAndPort(address);
}

/** 스킴만 다를 때는 스킴까지 적습니다. 같은 도메인 둘이 나란히 나와 차이를 놓치기 때문입니다. */
function withScheme(address: Address): string {
  return `${address.scheme}://${shortAddress(address)}`;
}

/** 맞지 않는 항목의 경고 종류와 그 문장에 넣을 주소입니다. 맞는 항목이면 null입니다. */
type Warning =
  | { kind: 'site'; saved: string; site: string }
  | { kind: 'no_address' }
  | { kind: 'unreadable'; saved: string };

export function warningFor(item: Item, site: Site | null): Warning | null {
  if (item.match === 'match') return null;
  if (item.reason === 'no_address' || item.saved === null) return { kind: 'no_address' };
  if (site === null) return { kind: 'unreadable', saved: shortAddress(item.saved) };
  if (item.reason === 'scheme') {
    return { kind: 'site', saved: withScheme(item.saved), site: withScheme(site) };
  }
  return { kind: 'site', saved: shortAddress(item.saved), site: shortAddress(site) };
}
