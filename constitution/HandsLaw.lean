/-
  HandsLaw.lean — Formal constitutional invariants for Sanctum Hands (Door 2).
  Machine-checked with Lean 4 (zero `sorry`).
  Mirrors SPEC.md Section 2 strict fail-closed enforcement order, including
  origin-locked Safari AXWebArea confinement (Council 7-seat conditional approval).
-/

namespace SanctumHands

inductive DenyReason where
  | callerUnauthorized
  | denylistedBundle
  | notAllowlisted
  | safariDisabledByFlag
  | whatsappDisabledByFlag
  | noActiveLease
  | leaseRevoked
  | leaseExpired
  | leaseCallerMismatch
  | targetPidDrift
  | targetIdentityDrift
  | actionBudgetExceeded
  | axElementPidEscape
  | webHostRequired
  | safariChromeEscape
  | webOriginMismatch
  | chatTargetRequired
  | chatTargetMismatch
  | secureFieldBlocked
  | auditLogUnavailable
  deriving DecidableEq, Repr

inductive Decision where
  | allow
  | deny (reason : DenyReason)
  deriving DecidableEq, Repr

structure AppIdentity where
  bundleId : String
  teamId   : String
  cdhash   : String
  deriving DecidableEq, Repr

structure Lease where
  leaseId      : String
  callerUid    : Nat
  callerToken  : String
  targetPid    : Nat
  targetId     : AppIdentity
  allowedHost  : Option String
  allowedChat  : Option String
  maxActions   : Nat
  expiresMono  : Nat
  revoked      : Bool
  biometricOk  : Bool
  deriving DecidableEq, Repr

structure ActionContext where
  peerUid              : Nat
  expectedUid          : Nat
  tokenValid           : Bool
  callerToken          : String
  nowMono              : Nat
  lease                : Option Lease
  livePid              : Nat
  liveId               : AppIdentity
  axElementPid         : Nat
  isDenylisted         : Bool
  isAllowlisted        : Bool
  isSafariTarget       : Bool
  safariFlagDisabled   : Bool
  isWhatsAppTarget     : Bool
  whatsappFlagDisabled : Bool
  isVerifiedWebContent : Bool
  inWebArea            : Bool
  observedOriginOk     : Bool
  observedChatOk       : Bool
  actionCount          : Nat
  isSecureField        : Bool
  auditWritable        : Bool
  deriving DecidableEq, Repr

/-- Deterministic fail-closed evaluator matching SPEC.md Section 2. -/
def evaluate (ctx : ActionContext) : Decision :=
  if ctx.peerUid != ctx.expectedUid || !ctx.tokenValid then
    .deny .callerUnauthorized
  else if ctx.isDenylisted then
    .deny .denylistedBundle
  else if !ctx.isAllowlisted then
    .deny .notAllowlisted
  else if ctx.isSafariTarget && ctx.safariFlagDisabled then
    .deny .safariDisabledByFlag
  else if ctx.isWhatsAppTarget && ctx.whatsappFlagDisabled then
    .deny .whatsappDisabledByFlag
  else
    match ctx.lease with
    | none => .deny .noActiveLease
    | some l =>
      if l.revoked || !l.biometricOk then
        .deny .leaseRevoked
      else if ctx.nowMono >= l.expiresMono then
        .deny .leaseExpired
      else if l.callerUid != ctx.peerUid || l.callerToken != ctx.callerToken then
        .deny .leaseCallerMismatch
      else if ctx.livePid != l.targetPid then
        .deny .targetPidDrift
      else if ctx.liveId != l.targetId then
        .deny .targetIdentityDrift
      else if ctx.actionCount >= l.maxActions then
        .deny .actionBudgetExceeded
      else if ctx.axElementPid != l.targetPid && !(ctx.isSafariTarget && ctx.isVerifiedWebContent) then
        .deny .axElementPidEscape
      else if ctx.isSafariTarget && l.allowedHost.isNone then
        .deny .webHostRequired
      else if ctx.isSafariTarget && !ctx.inWebArea then
        .deny .safariChromeEscape
      else if ctx.isSafariTarget && !ctx.observedOriginOk then
        .deny .webOriginMismatch
      else if ctx.isWhatsAppTarget && l.allowedChat.isNone then
        .deny .chatTargetRequired
      else if ctx.isWhatsAppTarget && !ctx.observedChatOk then
        .deny .chatTargetMismatch
      else if ctx.isSecureField then
        .deny .secureFieldBlocked
      else if !ctx.auditWritable then
        .deny .auditLogUnavailable
      else
        .allow

private theorem allow_gate_extract (ctx : ActionContext) (h : evaluate ctx = .allow) :
    ctx.peerUid = ctx.expectedUid ∧
    ctx.tokenValid = true ∧
    ctx.isDenylisted = false ∧
    ctx.isAllowlisted = true ∧
    !(ctx.isSafariTarget && ctx.safariFlagDisabled) = true ∧
    !(ctx.isWhatsAppTarget && ctx.whatsappFlagDisabled) = true ∧
    ∃ l,
      ctx.lease = some l ∧
      l.revoked = false ∧
      l.biometricOk = true ∧
      ctx.nowMono < l.expiresMono ∧
      l.callerUid = ctx.peerUid ∧
      l.callerToken = ctx.callerToken ∧
      ctx.livePid = l.targetPid ∧
      ctx.liveId = l.targetId ∧
      ctx.actionCount < l.maxActions ∧
      (ctx.axElementPid = l.targetPid ∨ (ctx.isSafariTarget = true ∧ ctx.isVerifiedWebContent = true)) ∧
      (ctx.isSafariTarget = true → l.allowedHost.isSome = true ∧ ctx.inWebArea = true ∧ ctx.observedOriginOk = true) ∧
      (ctx.isWhatsAppTarget = true → l.allowedChat.isSome = true ∧ ctx.observedChatOk = true) ∧
      ctx.isSecureField = false ∧
      ctx.auditWritable = true := by
  unfold evaluate at h
  by_cases h1 : (ctx.peerUid != ctx.expectedUid || !ctx.tokenValid) = true
  · simp only [h1, ↓reduceIte] at h; cases h
  simp only [h1] at h
  by_cases h2 : ctx.isDenylisted = true
  · simp only [h2, ↓reduceIte] at h; cases h
  simp only [h2] at h
  by_cases h3 : (!ctx.isAllowlisted) = true
  · simp only [h3, ↓reduceIte] at h; cases h
  simp only [h3] at h
  by_cases h4 : (ctx.isSafariTarget && ctx.safariFlagDisabled) = true
  · simp only [h4, ↓reduceIte] at h; cases h
  simp only [h4] at h
  by_cases h4w : (ctx.isWhatsAppTarget && ctx.whatsappFlagDisabled) = true
  · simp only [h4w, ↓reduceIte] at h; cases h
  simp only [h4w] at h
  cases hlease : ctx.lease with
  | none => rw [hlease] at h; cases h
  | some l =>
    rw [hlease] at h
    dsimp only at h
    by_cases h5 : (l.revoked || !l.biometricOk) = true
    · simp only [h5, ↓reduceIte] at h; cases h
    simp only [h5] at h
    by_cases h6 : ctx.nowMono ≥ l.expiresMono
    · simp only [h6, ↓reduceIte] at h; cases h
    simp only [h6, ↓reduceIte] at h
    by_cases h7 : (l.callerUid != ctx.peerUid || l.callerToken != ctx.callerToken) = true
    · simp only [h7, ↓reduceIte] at h; cases h
    simp only [h7] at h
    by_cases h8 : (ctx.livePid != l.targetPid) = true
    · simp only [h8, ↓reduceIte] at h; cases h
    simp only [h8] at h
    by_cases h9 : (ctx.liveId != l.targetId) = true
    · simp only [h9, ↓reduceIte] at h; cases h
    simp only [h9] at h
    by_cases h10 : ctx.actionCount ≥ l.maxActions
    · simp only [h10, ↓reduceIte] at h; cases h
    simp only [h10, ↓reduceIte] at h
    by_cases h11 : (ctx.axElementPid != l.targetPid && !(ctx.isSafariTarget && ctx.isVerifiedWebContent)) = true
    · simp only [h11, ↓reduceIte] at h; cases h
    simp only [h11] at h
    by_cases h12 : (ctx.isSafariTarget && l.allowedHost.isNone) = true
    · simp only [h12, ↓reduceIte] at h; cases h
    simp only [h12] at h
    by_cases h13 : (ctx.isSafariTarget && !ctx.inWebArea) = true
    · simp only [h13, ↓reduceIte] at h; cases h
    simp only [h13] at h
    by_cases h14 : (ctx.isSafariTarget && !ctx.observedOriginOk) = true
    · simp only [h14, ↓reduceIte] at h; cases h
    simp only [h14] at h
    by_cases h14a : (ctx.isWhatsAppTarget && l.allowedChat.isNone) = true
    · simp only [h14a, ↓reduceIte] at h; cases h
    simp only [h14a] at h
    by_cases h14b : (ctx.isWhatsAppTarget && !ctx.observedChatOk) = true
    · simp only [h14b, ↓reduceIte] at h; cases h
    simp only [h14b] at h
    by_cases h15 : ctx.isSecureField = true
    · simp only [h15, ↓reduceIte] at h; cases h
    simp only [h15] at h
    by_cases h16 : (!ctx.auditWritable) = true
    · simp only [h16, ↓reduceIte] at h; cases h
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, l, rfl, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or] at h1; exact Classical.not_not.mp h1.1
    · simp only [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', not_or] at h1; cases hb : ctx.tokenValid <;> simp_all
    · cases hb : ctx.isDenylisted <;> simp_all
    · cases hb : ctx.isAllowlisted <;> simp_all
    · cases hb : (ctx.isSafariTarget && ctx.safariFlagDisabled) <;> simp_all
    · cases hb : (ctx.isWhatsAppTarget && ctx.whatsappFlagDisabled) <;> simp_all
    · simp only [Bool.or_eq_true, Bool.not_eq_true', not_or] at h5; cases hb : l.revoked <;> simp_all
    · simp only [Bool.or_eq_true, Bool.not_eq_true', not_or] at h5; cases hb : l.biometricOk <;> simp_all
    · exact Nat.lt_of_not_ge h6
    · simp only [Bool.or_eq_true, bne_iff_ne, not_or] at h7; exact Classical.not_not.mp h7.1
    · simp only [Bool.or_eq_true, bne_iff_ne, not_or] at h7; exact Classical.not_not.mp h7.2
    · simp only [bne_iff_ne] at h8; exact Classical.not_not.mp h8
    · simp only [bne_iff_ne] at h9; exact Classical.not_not.mp h9
    · exact Nat.lt_of_not_ge h10
    · simp only [Bool.and_eq_true, bne_iff_ne, Bool.not_eq_true'] at h11
      by_cases heq : ctx.axElementPid = l.targetPid
      · exact Or.inl heq
      · right
        have hnot : ¬((ctx.isSafariTarget && ctx.isVerifiedWebContent) = false) := fun hf => h11 ⟨heq, hf⟩
        cases hs : ctx.isSafariTarget <;> cases hv : ctx.isVerifiedWebContent <;> simp_all
    · intro hsaf
      refine ⟨?_, ?_, ?_⟩
      · cases hh : l.allowedHost <;> simp_all
      · cases hw : ctx.inWebArea <;> simp_all
      · cases ho : ctx.observedOriginOk <;> simp_all
    · intro hwa
      refine ⟨?_, ?_⟩
      · cases hc : l.allowedChat <;> simp_all
      · cases hco : ctx.observedChatOk <;> simp_all
    · cases hb : ctx.isSecureField <;> simp_all
    · cases hb : ctx.auditWritable <;> simp_all

/-- Theorem 1: Unauthorized peer UID or invalid bearer token never allows. -/
theorem caller_mismatch_never_allows (ctx : ActionContext)
    (h : ctx.peerUid ≠ ctx.expectedUid ∨ ctx.tokenValid = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have g := allow_gate_extract ctx ha
  rcases h with hne | htok <;> simp_all

/-- Theorem 2: Denylist dominates allowlist and any active lease. -/
theorem denylist_dominates_everything (ctx : ActionContext)
    (h : ctx.isDenylisted = true) :
    evaluate ctx ≠ .allow := by
  intro ha
  have g := allow_gate_extract ctx ha
  simp_all

/-- Theorem 3: Non-allowlisted target never allows. -/
theorem non_allowlisted_never_allows (ctx : ActionContext)
    (h : ctx.isAllowlisted = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have g := allow_gate_extract ctx ha
  simp_all

/-- Theorem 4: Idle state (no lease) never allows. -/
theorem idle_never_allows (ctx : ActionContext)
    (h : ctx.lease = none) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, l, hl, _⟩ := allow_gate_extract ctx ha
  simp_all

/-- Theorem 5: Expired, revoked, or non-biometric lease never allows. -/
theorem expired_or_revoked_lease_never_allows (ctx : ActionContext) (l : Lease)
    (hl : ctx.lease = some l)
    (hbad : l.revoked = true ∨ l.biometricOk = false ∨ ctx.nowMono ≥ l.expiresMono) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, l', hl', hrev, hbio, hlt, _⟩ := allow_gate_extract ctx ha
  rw [hl] at hl'
  cases hl'
  rcases hbad with hr | hb | hge
  · simp_all
  · simp_all
  · exact Nat.not_lt_of_ge hge hlt

/-- Theorem 6: PID drift, cdhash/bundle/team drift, or unverified cross-process AX element never allows. -/
theorem pid_or_identity_drift_never_allows (ctx : ActionContext) (l : Lease)
    (hl : ctx.lease = some l)
    (hdrift : ctx.livePid ≠ l.targetPid ∨ ctx.liveId ≠ l.targetId ∨
      (ctx.axElementPid ≠ l.targetPid ∧ (ctx.isSafariTarget = false ∨ ctx.isVerifiedWebContent = false))) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, l', hl', _, _, _, _, _, hpid, hid, _, hax, _⟩ := allow_gate_extract ctx ha
  rw [hl] at hl'
  cases hl'
  rcases hdrift with hp | hi | ⟨hne, hsub⟩
  · exact hp hpid
  · exact hi hid
  · rcases hax with heq | ⟨hsaf, hvc⟩
    · exact hne heq
    · rcases hsub with hns | hnv <;> simp_all

/-- Theorem 7: AXSecureTextField / password input never allows. -/
theorem secure_field_never_allows (ctx : ActionContext)
    (h : ctx.isSecureField = true) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hsec, _⟩ := allow_gate_extract ctx ha
  simp_all

/-- Theorem 8: Unwritable audit log fails closed and never allows. -/
theorem audit_failure_fails_closed (ctx : ActionContext)
    (h : ctx.auditWritable = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, haud⟩ := allow_gate_extract ctx ha
  simp_all

/-- Theorem 9: Safari without an exact allowedHost or with origin mismatch never allows. -/
theorem safari_origin_mismatch_never_allows (ctx : ActionContext) (l : Lease)
    (hl : ctx.lease = some l)
    (hsaf : ctx.isSafariTarget = true)
    (hbad : l.allowedHost = none ∨ ctx.observedOriginOk = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, l', hl', _, _, _, _, _, _, _, _, _, hsafGates, _⟩ := allow_gate_extract ctx ha
  rw [hl] at hl'
  cases hl'
  have ⟨hhost, _, horig⟩ := hsafGates hsaf
  rcases hbad with hnone | hmis <;> simp_all

/-- Theorem 10: Safari actions outside AXWebArea (toolbar, address bar, tabs, menus) never allow. -/
theorem safari_chrome_escape_never_allows (ctx : ActionContext)
    (hsaf : ctx.isSafariTarget = true)
    (hchrome : ctx.inWebArea = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hsafGates, _⟩ := allow_gate_extract ctx ha
  have ⟨_, hweb, _⟩ := hsafGates hsaf
  simp_all

/-- Theorem 11: Safari config flag kill switch dominates even an active Touch ID lease. -/
theorem safari_flag_kill_switch_dominates (ctx : ActionContext)
    (hsaf : ctx.isSafariTarget = true)
    (hflag : ctx.safariFlagDisabled = true) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, hkill, _⟩ := allow_gate_extract ctx ha
  simp_all

/-- Theorem 12: WhatsApp without an exact allowedChat or with active chat drift never allows. -/
theorem whatsapp_chat_mismatch_never_allows (ctx : ActionContext) (l : Lease)
    (hl : ctx.lease = some l)
    (hwa : ctx.isWhatsAppTarget = true)
    (hbad : l.allowedChat = none ∨ ctx.observedChatOk = false) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, _, l', hl', _, _, _, _, _, _, _, _, _, _, hwaGates, _⟩ := allow_gate_extract ctx ha
  rw [hl] at hl'
  cases hl'
  have ⟨hchat, hobs⟩ := hwaGates hwa
  rcases hbad with hnone | hmis <;> simp_all

/-- Theorem 13: WhatsApp config flag kill switch dominates even an active Touch ID lease. -/
theorem whatsapp_flag_kill_switch_dominates (ctx : ActionContext)
    (hwa : ctx.isWhatsAppTarget = true)
    (hflag : ctx.whatsappFlagDisabled = true) :
    evaluate ctx ≠ .allow := by
  intro ha
  have ⟨_, _, _, _, _, hkill, _⟩ := allow_gate_extract ctx ha
  simp_all

end SanctumHands
