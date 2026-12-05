
void FUN_140008a04(uint param_1)

{
                    /* WARNING: Could not recover jumptable at 0x000140008a24. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  EnterCriticalSection
            ((&DAT_14001b060)[(longlong)(int)param_1 >> 6] + (ulonglong)(param_1 & 0x3f) * 0x48);
  return;
}

