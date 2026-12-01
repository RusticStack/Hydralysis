
void FUN_14000f17f(undefined8 param_1,longlong param_2)

{
                    /* WARNING: Could not recover jumptable at 0x000140008a4c. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  LeaveCriticalSection
            ((&DAT_14001b060)[(longlong)(int)*(uint *)(param_2 + 0x60) >> 6] +
             (ulonglong)(*(uint *)(param_2 + 0x60) & 0x3f) * 0x48);
  return;
}

