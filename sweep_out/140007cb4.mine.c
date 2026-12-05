
/* Library Function - Single Match
    __acrt_initialize_multibyte
   
   Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release */

undefined8 __acrt_initialize_multibyte(void)

{
  ulonglong in_RAX;
  __acrt_ptd *p_Var1;
  
  if (DAT_14001adfc == '\0') {
    DAT_14001ade8 = &DAT_14001a410;
    DAT_14001adf0 = &DAT_14001a0d0;
    DAT_14001ade0 = &DAT_14001a300;
    p_Var1 = (__acrt_ptd *)FUN_140005f7c();
    in_RAX = FUN_14000798c(-3,'\x01',p_Var1,(__crt_multibyte_data **)&DAT_14001adf0);
    DAT_14001adfc = '\x01';
  }
  return CONCAT71((int7)(in_RAX >> 8),1);
}

