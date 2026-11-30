"""BitLocker Recovery Key Audit: every Windows device read against what BitLocker needs to be worth having on the day a
laptop asks for its key: the disk encrypted with the method the policy asks for, protection switched on, a recovery key
backed up where the service desk can find it, keys rotated after someone has read them, and recoveries that point at a
firmware or BIOS rollout before the phones start ringing."""
__version__ = "1.0.0"
