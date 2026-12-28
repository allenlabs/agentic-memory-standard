# ANNOUNCE — AMS v0.1 public review and Itnory free beta waitlist

Working draft for internal review. Not yet published.
English first; Korean translation below (한국어는 아래에).

---

## English

### The Agentic Memory Standard (AMS) v0.1 draft is open for public review

Allen Labs opens public review of the Agentic Memory Standard (AMS) v0.1
draft — an open specification for AI agent memory semantics — and opens the
waitlist for Itnory, an early-stage hosted free beta built on the reference
provider.

- Specification and repository: https://github.com/allenlabs/agentic-memory-standard
- Open review questions: `REVIEW.md` in that repository
- Itnory beta waitlist: https://itnory.allenlabs.org

AMS was initiated by Allen Labs. The long-term goal is stewardship by a
neutral standards foundation, in the spirit of the Model Context Protocol's
move to the Linux Foundation's Agentic AI Foundation. Code and, during the
draft phase, specification text are licensed Apache-2.0; contributions
require DCO sign-off. A dedicated specification IP policy will be reviewed
before external contributions are accepted.

### What AMS v0.1 defines

AMS v0.1 (draft) defines a transport-independent data model and operational
contract for storing, retrieving, updating, disclosing, auditing, and
deleting long-lived agent memory across heterogeneous clients, models, and
memory providers:

- A `MemoryRecord` revision model with structured provenance, explicit
  supersession, and an append-only lineage per logical memory.
- Core operations: `add`, `search`, `get`, `update`, `forget`, `explain`.
- Three service-level profiles: `Sealed`, `Connected-Share`,
  `Connected-Assist`.
- Portability: export/import that preserves meaning or reports the loss.
- Conformance profiles (Section 6) and a public test suite (Section 8)
  that check these semantics on the tested surfaces. Results are
  self-reported; the standard defines the suite but does not certify, and
  passing does not rule out untested access paths (Sections 6.10 and 8.9).

The normative language of the specification follows RFC 2119 and RFC 8174.

### The core requires no embeddings

Core AMS storage, export, and query semantics must not depend on vector
embeddings, proprietary ranking models, or vendor-specific latent
representations. Core search filters are deterministic (namespace, status,
service level, time ranges, and exact-match blind tokens). Search and
ranking beyond that are an implementation choice, subject to the profile
restrictions below.

Server-side embeddings are prohibited in the Sealed and Connected-Share
profiles, because plaintext embeddings are quasi-plaintext. Content
filters and semantic retrieval require the Connected-Assist profile and
its authorization rules.

### Service levels: Sealed and Connected

- **Sealed (operator-blind).** The client encrypts each record payload
  (AES-256-GCM, per-record data encryption keys wrapped by a
  Principal-controlled key). The Store holds ciphertext and minimal
  lifecycle metadata only; it must not possess decryption keys and must
  not generate server-side embeddings or semantic derivatives.
- **Connected-Share (operator-blind relay).** The client re-encrypts
  selected content to a verified recipient under a `DisclosureGrant`. The
  Store handles ciphertext only and must not run content search, including
  lexical search, over Share records.
- **Connected-Assist.** The Store may process plaintext only with the
  Principal's affirmative opt-in and an active Assist grant covering the
  operation. Embeddings additionally require the grant to name them, and
  retention requires a persistent grant. Implementations must explain the
  risk of recovering source meaning from embeddings before Assist is
  enabled.

In v0.1, mutations (`add`, `update`, `forget`, profile transitions, grant
issuance) are Principal-only; grants authorize reading and Assist
processing only. Profile transitions re-encrypt client-side for the target
records only.

### Forget propagation: what is guaranteed, and what is not

`forget` requires the authenticated owning Principal and targets one exact
revision plus its transitive contributions within the provider's control
(to forget a whole lineage, target every surviving revision). Derived data
— derived records, summaries, embeddings, search indexes, caches
(including retry responses), persistent agent context, and
provider-controlled training datasets — must remain traceable to source
record IDs so deletion can propagate to them.

Every accepted `forget` returns a machine-readable propagation report
(Section 4.8) with a per-category disposition (`deleted`, `crypto_erased`,
`recomputed`, `invalidated`, `pending`, `deferred`, `failed`,
`not_applicable`, `unverified`) and an aggregate status (`accepted`,
`in_progress`, `completed`, `partial`, `failed`).

The specification is explicit about limits:

- Logical deletion, physical deletion, and cryptographic erasure are
  distinct outcomes; an implementation must not report physical deletion
  or cryptographic erasure solely because logical deletion occurred.
- Removal from immutable backups may be deferred only when the backup is
  unavailable to ordinary operations, deletion state is enforced during
  restoration, restored data stays subject to propagation, and the
  retention period is disclosed (Section 4.6); this is reported as
  `deferred` with a `deadline` or `retention_policy_ref` and aggregate
  status `partial`, never `completed`.
- Copies held by genuinely independent external recipients are listed in
  the report's `limitations`; deletion by such a recipient must not be
  claimed without that recipient's confirmation.
- Removing training examples from a dataset is not represented as removing
  their influence from previously trained model parameters.
- A `completed` report must not imply that previously disclosed
  information has been removed from all external systems.
- Tombstones and deletion epochs are the mechanism that blocks
  resurrection via imports, replays, and backup restoration — but only
  within verified deletion history: a fresh Store cannot infer past
  deletions from an old export, and imports whose deletion-state freshness
  cannot be verified must be refused or quarantined (Section 7.2).

### Guarantee levels (Section 10.2)

Each storage binding must publish a `guarantee_level` for its declared
scope:

| Level | Meaning |
|---|---|
| `full` | The binding guarantees all applicable AMS semantics throughout the declared scope. |
| `partial` | The binding guarantees a specified subset of applicable semantics and identifies the limits of each remaining guarantee. |
| `best-effort` | The binding attempts to preserve AMS semantics but guarantees no fixed subset across the declared scope. |

The declaration must list each weakened or unsupported semantic, the
affected operations and conditions, and the observable consequence or
failure behavior, and must state explicitly when there are no gaps. A
binding must refuse any operation that would violate Section 0 — for
example, if it cannot durably record an exposure attempt, it must refuse
disclosure even at `best-effort`. Guarantee levels describe storage
capabilities: they must not relax the Section 0 normative decisions and
do not substitute for conformance under Sections 6 and 8.

### Itnory free beta

[Itnory](https://itnory.allenlabs.org) is Allen Labs' early-stage hosted
free beta built on the reference provider, offering Sealed-profile
(ciphertext-payload) storage, waitlist onboarding, and data export and
deletion. No AMS conformance claim is made for the hosted beta yet; the
provider is an early implementation.

- Access is rolled out gradually via waitlist invitation. Joining the
  waitlist does not guarantee immediate access, and public sign-up is not
  yet open.
- No payment method is required during the free beta. Draft terms commit
  to at least 30 days' advance notice before any paid transition, and to
  no automatic billing or paid conversion without explicit opt-in.
- For Sealed records the Itnory provider stores payload ciphertext only
  and holds no decryption keys, so it cannot decrypt record content. Per
  the spec's claim rules (Section 8.9), this is conditioned on the
  residual metadata the service can still observe — envelope metadata such
  as identifiers, timestamps, and status, plus access patterns, as
  disclosed in the draft privacy policy. It is a design property of the
  Sealed profile, not an independently verified conformance claim. The
  guarantee covers the Itnory Provider only: if you choose an external
  store such as Notion, EdgeEver, or Obsidian, that store's operator is
  not covered; putting plaintext into an external store is your explicit
  choice.
- Under the draft privacy policy: export covers all non-forgotten records;
  record deletion is self-service; full account deletion is handled on
  request; database backups expire on a rolling schedule of up to 30 days.
- The intended operating model is two mode-separated deployments:
  https://sealed.itnory.allenlabs.org (Sealed) and
  https://connected.itnory.allenlabs.org (Connected), each with its own
  database and JWT audience, so a token minted for one mode is rejected by
  the other. Mode is fixed per deployment; moving between modes is an
  explicit migration, never in-place. Current enforcement status, per the
  provider's
  [deployment mode segregation doc](https://github.com/allenlabs/memory-provider/blob/main/docs/segregation.md):
  JWT audience separation is enforced in code, but route-level mode gating
  is not yet implemented — the shared worker entry currently serves all
  profiles on any deployment, the `PROVIDER_MODE` variable is advisory
  only (no code reads it yet), storage isolation is operational rather
  than code-enforced, and no CI gate exists yet. Treat the two URLs as the
  intended model until those gaps close.
- Under the draft privacy policy, waitlist email addresses are used solely
  for managing the waitlist queue and sending beta invitations and
  onboarding instructions; for essential service, security, and beta
  program notices (including the 30-day paid-transition notice); and for
  verifying and fulfilling support, access, export, or deletion requests.
  They are not sold, shared with third-party data brokers, or used for
  third-party behavioral advertising.

The beta [privacy policy](https://github.com/allenlabs/memory-provider/blob/main/docs/privacy.md)
and [terms of service](https://github.com/allenlabs/memory-provider/blob/main/docs/terms.md)
are drafts, subject to counsel review before public launch; nothing here is
legal advice.

Reference provider: https://github.com/allenlabs/memory-provider
(early implementation, AGPL-3.0; storage drivers for memory, sqlite, D1,
and postgres). The AMS specification and agent plugin are Apache-2.0; the
provider implementation is AGPL-3.0 so hosted derivatives remain
open-source.

### How to participate in the review

1. Read the draft specification: `spec/SPEC.md`.
2. Read the consolidated open review questions (P1/P2) in `REVIEW.md`;
   P0 issues from internal review have already been fixed.
3. File concrete feedback with the specification review issue template:
   https://github.com/allenlabs/agentic-memory-standard/issues/new?template=spec-review.yml
4. Join broader design threads in GitHub Discussions:
   https://github.com/allenlabs/agentic-memory-standard/discussions
5. See `CONTRIBUTING.md` before opening pull requests; commits require
   DCO sign-off (`git commit -s`).

### Status

Draft v0.1 in progress. This announcement describes the draft as written;
open P1/P2 items in `REVIEW.md` may change it before v0.1 is finalized.

---

## 한국어

### Agentic Memory Standard(AMS) v0.1 초안 공개 리뷰 시작

Allen Labs은 AI 에이전트 메모리의 의미를 정의하는 개방형 표준
Agentic Memory Standard(AMS) v0.1 초안의 공개 리뷰를 시작하며, 참조 제공자
위에 만든 초기 단계 호스팅 무료 베타 Itnory의 대기자 명단(waitlist)도 함께
연다.

- 표준 및 GitHub 저장소: https://github.com/allenlabs/agentic-memory-standard
- 공개 리뷰 쟁점 정리: 같은 GitHub 저장소의 `REVIEW.md`
- Itnory 베타 대기자 명단: https://itnory.allenlabs.org

AMS는 Allen Labs이 시작한 표준이다. 장기 목표는 모델 컨텍스트 프로토콜(MCP)
이 리눅스 재단의 Agentic AI Foundation(AAIF)으로 옮겨간 것처럼 중립 표준
재단이 운영을 맡는 것이다. 코드와 초안 단계의 표준 문서는 Apache-2.0으로
제공되며, 기여에는 DCO 서명(sign-off)이 필요하다. 외부 기여를 받기 전에
전용 표준 IP 정책이 검토될 예정이다.

### AMS v0.1이 정의하는 것

AMS v0.1(초안)은 서로 다른 클라이언트, 모델, 메모리 제공자 사이에서
장기 에이전트 메모리의 저장·조회·갱신·공개·감사·삭제를 위한 전송 방식
독립적인 데이터 모델과 운영 계약을 정의한다.

- 구조화된 출처(provenance), 명시적 대체(supersession), 논리 메모리별
  추가 전용 계보(lineage)를 갖춘 `MemoryRecord` 리비전 모델
- 핵심 연산: `add`, `search`, `get`, `update`, `forget`, `explain`
- 세 가지 서비스 수준 프로파일: `Sealed`, `Connected-Share`,
  `Connected-Assist`
- 이식성: 의미를 보존하거나 손실을 보고하는 export/import
- 적합성 프로파일(섹션 6)과 공개 테스트 스위트(섹션 8)로, 테스트된 표면에서
  이 의미론을 검사한다. 결과는 자기 보고(self-reported)이며, 표준은 스위트를
  정의할 뿐 인증(certify)하지 않고, 테스트 통과가 테스트되지 않은 접근
  경로까지 배제하지는 않는다(섹션 6.10, 8.9).

표준의 규범 문구는 RFC 2119와 RFC 8174를 따른다.

### 코어는 임베딩을 요구하지 않는다

AMS 코어의 저장·export·질의 의미론은 벡터 임베딩, 독점 순위 모델, 벤더
고유 잠재 표현에 의존해서는 안 된다. 코어 검색 필터는 결정적이다
(네임스페이스, 상태, 서비스 수준, 시간 범위, 블라인드 토큰의 정확 일치).
그 이상의 검색과 순위는 아래 프로파일 제한을 따르는 구현 선택 사항이다.

Sealed 및 Connected-Share 프로파일에서는 서버 측 임베딩이 금지된다.
평문 임베딩은 준평문(quasi-plaintext)이기 때문이다. 내용 필터와 의미
검색은 Connected-Assist 프로파일과 그 인가 규칙을 요구한다.

### 서비스 수준: Sealed와 Connected

- **Sealed(운영자 블라인드).** 클라이언트가 각 레코드 페이로드를 암호화한다
  (AES-256-GCM, 레코드별 데이터 암호화 키를 사용자(Principal)가 통제하는
  키로 감싸는 봉투 암호화). 스토어는 암호문과 최소한의 생명주기 메타데이터만
  보관하며, 복호화 키를 가져서는 안 되고 서버 측 임베딩이나 의미 파생물을
  생성해서도 안 된다.
- **Connected-Share(운영자 블라인드 릴레이).** 클라이언트가 선택한 내용을
  `DisclosureGrant`에 따라 검증된 수신자를 위해 다시 암호화한다. 스토어는
  암호문만 다루며 Share 레코드에 대해 어휘 검색을 포함한 내용 검색을
  실행해서는 안 된다.
- **Connected-Assist.** 스토어는 사용자의 명시적 옵트인과 해당 연산을
  포괄하는 유효한 Assist grant가 있을 때만 평문을 처리할 수 있다.
  임베딩은 grant에 명시된 경우에만 추가로 가능하며, 보존(retention)에는
  지속 grant가 필요하다. Assist를 활성화하기 전에 구현은 임베딩에서 원문
  의미를 복원할 수 있는 위험을 설명해야 한다.

v0.1에서 변경(`add`, `update`, `forget`, 프로파일 전환, grant 발급)은
사용자(Principal)만 할 수 있으며, grant는 읽기와 Assist 처리만 인가한다.
프로파일 전환은 대상 레코드에 대해서만 클라이언트 측에서 재암호화한다.

### forget 전파: 보장되는 것과 보장되지 않는 것

`forget`은 인증된 소유 사용자(Principal)만 요청할 수 있으며, 정확히 한
리비전과 제공자 통제 범위 안의 그 전이적 기여분을 대상으로 한다(전체
계보를 잊으려면 살아남은 모든 리비전을 대상으로 한다). 파생 데이터 — 파생
레코드, 요약, 임베딩, 검색 인덱스, 캐시(재시도 응답 포함), 지속 에이전트
컨텍스트, 제공자 통제 학습 데이터셋 — 는 삭제가 전파될 수 있도록 원본
레코드 ID로 추적 가능해야 한다.

수락된 모든 `forget`은 기계 판독 가능한 전파 보고서(섹션 4.8)를 반환한다.
카테고리별 처리 결과(`deleted`, `crypto_erased`, `recomputed`,
`invalidated`, `pending`, `deferred`, `failed`, `not_applicable`,
`unverified`)와 종합 상태(`accepted`, `in_progress`, `completed`,
`partial`, `failed`)를 포함한다.

표준은 한계를 명시한다.

- 논리 삭제, 물리 삭제, 암호학적 소거는 서로 다른 결과이며, 논리 삭제만
  일어났다는 이유로 물리 삭제나 암호학적 소거를 보고해서는 안 된다.
- 불변 백업에서의 제거는 백업이 일반 연산에 사용할 수 없고, 복원 중 삭제
  상태가 적용되며, 복원된 데이터가 전파 대상으로 남고, 보존 기간이 공개된
  경우에만 지연될 수 있다(섹션 4.6). 이는 `deadline` 또는
  `retention_policy_ref`와 함께 `deferred`로 보고되고 종합 상태는
  `partial`이지 결코 `completed`가 아니다.
- 진정으로 독립적인 외부 수신자가 보유한 사본은 보고서의 `limitations`에
  나열되며, 해당 수신자의 확인 없이는 그 수신자에 의한 삭제를 주장해서는
  안 된다.
- 학습 데이터셋에서 예시를 제거하는 것은 이미 학습된 모델 파라미터에서
  그 영향을 제거한 것으로 표현되어서는 안 된다.
- `completed` 보고서는 이전에 공개된 정보가 모든 외부 시스템에서
  제거되었음을 의미해서는 안 된다.
- 툼스톤(tombstone)과 삭제 에포크(deletion epoch)는 import, 재생(replay),
  백업 복원으로 인한 부활을 막는 장치이지만 검증된 삭제 이력 내에서만
  동작한다. 새 스토어는 오래된 export만으로 과거 삭제를 알 수 없으며,
  삭제 상태의 최신성을 검증할 수 없는 import는 거부되거나 격리되어야
  한다(섹션 7.2).

### 보장 등급(섹션 10.2)

각 스토리지 바인딩은 선언된 범위에 대해 `guarantee_level`을 공개해야 한다.

| 등급 | 의미 |
|---|---|
| `full` | 바인딩이 선언된 범위 전체에서 적용 가능한 모든 AMS 의미론을 보장한다. |
| `partial` | 바인딩이 적용 가능한 의미론 중 지정된 일부를 보장하며, 나머지 각 보장의 한계를 명시한다. |
| `best-effort` | 바인딩이 선언된 범위 전반에서 AMS 의미론 보존을 시도하지만 고정된 일부를 보장하지 않는다. |

선언은 약화되거나 지원되지 않는 각 의미론, 영향받는 연산과 조건, 관찰
가능한 결과 또는 실패 동작을 나열해야 하며, 빈틈이 없을 때는 그 사실을
명시해야 한다. 바인딩은 섹션 0을 위반하는 연산을 거부해야 한다 — 예를
들어 노출 시도를 영구적으로 기록할 수 없다면 `best-effort`에서도 공개를
거부해야 한다. 보장 등급은 스토리지 능력을 설명하는 것이며, 섹션 0의
규범 결정을 완화할 수 없고 섹션 6, 8의 적합성을 대체하지 않는다.

### Itnory 무료 베타

[Itnory](https://itnory.allenlabs.org)는 Allen Labs이 참조 제공자 위에
만든 초기 단계 호스팅 무료 베타로, Sealed 프로파일(페이로드 암호문) 저장,
대기자 명단 온보딩, 데이터 export 및 삭제를 제공한다. 호스팅 베타에 대한
AMS 적합성 주장은 아직 하지 않으며, 제공자는 초기 구현이다.

- 접근은 대기자 명단 초대를 통해 단계적으로 이루어진다. 대기자 명단
  가입이 즉시 접근을 보장하지 않으며, 공개 가입은 아직 열리지 않았다.
- 무료 베타 동안 결제 수단이 필요하지 않다. 약관 초안은 유료 전환 전 최소
  30일 사전 공지와, 명시적 옵트인 없이는 자동 청구나 유료 전환이 없다는
  점을 약속한다.
- Sealed 레코드의 경우 Itnory 제공자는 페이로드 암호문만 저장하고 복호화
  키를 갖지 않으므로 레코드 내용을 복호화할 수 없다. 표준의 주장
  규칙(claim rules, 섹션 8.9)에 따라 이는 서비스가 여전히 관찰할 수 있는
  잔여 메타데이터(초안 개인정보 처리방침에 공개된 식별자·타임스탬프·상태
  등의 봉투 메타데이터와 접근 패턴)를 전제로 한다. Sealed 프로파일의 설계
  속성이지 독립적으로 검증된 적합성 주장이 아니다. 보장은 Itnory 제공자에게만
  적용된다. Notion, EdgeEver, Obsidian 같은 외부 스토어를 선택하면 그
  스토어의 운영자는 보장 대상이 아니며, 외부 스토어에 평문을 넣는 것은
  사용자의 명시적 선택이다.
- 초안 개인정보 처리방침에 따르면: export는 `forget` 처리되지 않은 모든
  레코드를 포함하고, 레코드 삭제는 셀프 서비스이며, 전체 계정 삭제는 요청에
  의하며, 데이터베이스 백업은 최대 30일의 롤링 일정으로 만료된다.
- 의도된 운영 모델은 모드별로 분리된 두 배포이다:
  https://sealed.itnory.allenlabs.org (Sealed)와
  https://connected.itnory.allenlabs.org (Connected)로, 각각 고유한
  데이터베이스와 JWT audience(토큰 대상, `aud`)를 가져 한 모드용으로 발급된
  토큰은 다른 모드에서 거부된다. 모드는 배포별로 고정되며, 모드 간 이동은
  명시적 마이그레이션이며, 배포를 그 자리에서(in-place) 전환하는 방식이
  아니다. 현재 적용 상태는 제공자의
  [배포 모드 분리 문서](https://github.com/allenlabs/memory-provider/blob/main/docs/segregation.md)에
  따르면: JWT audience 분리는 코드에서 적용되지만 라우트 수준 모드 게이팅은
  아직 구현되지 않았다 — 공유 워커 엔트리가 현재 어떤 배포에서든 모든
  프로파일을 제공하며, `PROVIDER_MODE` 변수는 권고 수준이고(아직 어떤
  코드도 읽지 않음) 스토리지 분리는 코드 적용이 아닌 운영상 분리이며, CI
  게이트도 아직 없다. 이 격차가 해소될 때까지 두 URL은 의도된 모델로
  보아야 한다.
- 초안 개인정보 처리방침에 따라, 대기자 이메일 주소는 다음 목적으로만
  사용된다: 대기자 명단 관리와 베타 초대·온보딩 안내 발송, 필수
  서비스·보안·베타 프로그램 관련 공지(유료 전환 30일 사전 공지 포함) 발송,
  그리고 지원·접근·export·삭제 요청의 확인 및 이행. 판매하거나 제3자
  데이터 브로커와 공유하거나 제3자 행동 광고에 사용하지 않는다.

베타 [개인정보 처리방침](https://github.com/allenlabs/memory-provider/blob/main/docs/privacy.md)과
[서비스 약관](https://github.com/allenlabs/memory-provider/blob/main/docs/terms.md)은 초안이며,
공개 출시 전 법률 검토 대상이다. 이 글의 어느 내용도 법률 자문이 아니다.

참조 제공자: https://github.com/allenlabs/memory-provider
(초기 구현, AGPL-3.0; memory, sqlite, D1, postgres 스토리지 드라이버).
AMS 표준과 에이전트 플러그인은 Apache-2.0이며, 제공자 구현은 호스팅
파생물도 오픈소스로 유지되도록 AGPL-3.0이다.

### 리뷰 참여 방법

1. 초안 표준 읽기: `spec/SPEC.md`
2. `REVIEW.md`의 통합 공개 리뷰 쟁점(P1/P2) 읽기. 내부 리뷰의 P0 쟁점은
   이미 수정되었다.
3. 표준 리뷰 이슈 템플릿으로 구체적인 피드백 제출:
   https://github.com/allenlabs/agentic-memory-standard/issues/new?template=spec-review.yml
4. GitHub Discussions에서 더 넓은 설계 논의 참여:
   https://github.com/allenlabs/agentic-memory-standard/discussions
5. 풀 리퀘스트 전에 `CONTRIBUTING.md` 확인. 커밋에는 DCO 서명(sign-off)
   (`git commit -s`)가 필요하다.

### 상태

초안 v0.1 작성 중. 이 공지는 작성된 초안을 있는 그대로 설명하며,
v0.1 확정 전 `REVIEW.md`의 미해결 P1/P2 항목에 따라 바뀔 수 있다.
