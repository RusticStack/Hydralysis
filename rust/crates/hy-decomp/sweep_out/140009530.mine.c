
void __acrt_locale_free_lc_time_if_unreferenced(longlong param_1)

{
  if (((param_1 != 0) && (param_1 != 0x140011690)) && (*(int *)(param_1 + 0x15c) == 0)) {
    __acrt_locale_free_time();
    FUN_1400066f0(param_1);
  }
  return;
}

