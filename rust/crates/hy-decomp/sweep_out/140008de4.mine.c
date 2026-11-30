
undefined __acrt_uninitialize_lowio(void)

{
  qword qVar1;
  
  qVar1 = 0;
  do {
    if (*(longlong *)(qVar1 + 0x14001b060) != 0) {
      __acrt_lowio_destroy_handle_array();
      *(undefined8 *)(qVar1 + 0x14001b060) = 0;
    }
    qVar1 = qVar1 + 8;
  } while (qVar1 < 0x400);
  return 1;
}

