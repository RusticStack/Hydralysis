
/* Library Function - Single Match
    _set_fmode
   
   Library: Visual Studio 2012 Release */

errno_t __cdecl _set_fmode(int _Mode)

{
  errno_t eVar1;
  __acrt_ptd *p_Var2;
  
  if (((_Mode - 0x4000U & 0xffff3fff) == 0) && (_Mode != 0xc000)) {
    LOCK();
    UNLOCK();
    eVar1 = 0;
    DAT_14001b05c = _Mode;
  }
  else {
    p_Var2 = FUN_14000664c();
    *(undefined4 *)p_Var2 = 0x16;
    FUN_1400064a4();
    eVar1 = 0x16;
  }
  return eVar1;
}

