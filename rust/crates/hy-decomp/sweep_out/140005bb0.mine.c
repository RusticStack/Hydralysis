
void operator()<>(undefined8 param_1,undefined4 *param_2,undefined8 *param_3,undefined4 *param_4)

{
  __acrt_lock(*param_2);
  replace_current_thread_locale_nolock(*(undefined8 *)*param_3,**(undefined8 **)param_3[1]);
  __acrt_unlock(*param_4);
  return;
}

