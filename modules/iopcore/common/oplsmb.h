
#ifndef __OPLSMB__
#define __OPLSMB__

typedef struct
{
    u32 MaxBufferSize;
    u32 SessionKey;
    char PrimaryDomainServerName[32];
    u8 EncryptionKey[8];
    u32 Capabilities;
    u16 MaxMpxCount;
    u8 SecurityMode; // 0 = share level, 1 = user level
    u8 PasswordType; // 0 = PlainText passwords, 1 = use challenge/response
    char Username[36];
    char Password[48]; // either PlainText, either hashed
    int PasswordLen;
    int HashedFlag;
    void *IOPaddr;
} server_specs_t;

typedef void (*OplSmbPwHashFunc_t)(server_specs_t *ss);

#define oplsmb_IMPORTS_start DECLARE_IMPORT_TABLE(oplsmb, 1, 3)
#define oplsmb_IMPORTS_end   END_IMPORT_TABLE

// The SMB init IRX uses the low two bits for the IOP module lifecycle.
#define OPL_SMB_INIT_FAILED (1 << 2)

int smb_NegotiateProt(void);
#define I_smb_NegotiateProt DECLARE_IMPORT(4, smb_NegotiateProt)
int smb_EnableEeClient(u32 address);
#define I_smb_EnableEeClient DECLARE_IMPORT(5, smb_EnableEeClient)
int smb_ConfigureEeLan(u32 ring);
#define I_smb_ConfigureEeLan DECLARE_IMPORT(6, smb_ConfigureEeLan)

#endif
