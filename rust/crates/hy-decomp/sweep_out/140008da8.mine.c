
bool __acrt_initialize_lowio(void)

{
  int iVar1;
  
  __acrt_lock(7);
  iVar1 = __acrt_lowio_ensure_fh_exists(0);
  if (iVar1 == 0) {
    FUN_140008ba0();
    FUN_140008ca0();
  }
  __acrt_unlock(7);
  return iVar1 == 0;
}

