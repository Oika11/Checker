namespace CheatChecker.Core;

public enum Classification { ConfirmedSignature, ConfirmedGameModification, PolicyViolation, ReviewRequired, VerifiedLegitimate, Unknown, NotChecked }
public enum UsageStatus { LoadedDuringInspection, ExecutionEvidenceAvailable, FilePresentOnly, UsageNotEstablished }
public enum SignatureStatus { Draft, PendingReview, Verified, Rejected, Revoked }
public enum AuthenticodeStatus { Valid, Invalid, Unsigned, Untrusted, RevocationUnknown, VerificationUnavailable }
public enum CoverageStatus { Completed, Partial, AccessDenied, Unavailable, Skipped, Error, Cancelled }
public enum InspectionMode { Quick, FullGame, Live, Custom }
public enum ArtifactType { GameFile, LoadedModule, ProcessImage, LogFile, IntegrityMismatch, MissingOriginalFile, ExtraFile }
public enum LauncherType { Unknown, Rockstar, Steam, Epic }
public enum DatabaseTrust { SignedTrusted, UnsignedEmpty, Rejected, Missing }
