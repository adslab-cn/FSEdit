package basic.utils;

public class getBinaryString {
    public static String toBinary(int num, int digits) {
        int value = 1 << digits | num;
        String bs = Integer.toBinaryString(value); //0x20 | 这个是为了保证这个string长度是6位数
        return  bs.substring(1);
    }

    /*public static void main(String[] args) {
        System.out.println(toBinary(0,5));
    }*/

}
