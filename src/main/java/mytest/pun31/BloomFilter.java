package mytest.pun31;

import java.util.*;


public class BloomFilter {
    private static BloomFilter bloomFilter;
    private  int DEFAULT_SIZE;
    private int[] seeds;

    public static BloomFilter getBloomFilter() {
        return bloomFilter;
    }

    public static void setBloomFilter(BloomFilter bloomFilter) {
        BloomFilter.bloomFilter = bloomFilter;
    }

    public int getDEFAULT_SIZE() {
        return DEFAULT_SIZE;
    }

    public void setDEFAULT_SIZE(int DEFAULT_SIZE) {
        this.DEFAULT_SIZE = DEFAULT_SIZE;
    }

    public int[] getSeeds() {
        return seeds;
    }

    public void setSeeds(int[] seeds) {
        this.seeds = seeds;
    }

    public SimpleHash[] getFunc() {
        return func;
    }

    public void setFunc(SimpleHash[] func) {
        this.func = func;
    }

    //    private BitSet bits;//T
    private SimpleHash[] func;//��ϣ����

    public static BloomFilter getInstance(int L, int k) {
        if (bloomFilter == null) {
            bloomFilter = new BloomFilter(L , k);
        }
        return bloomFilter;
    }

    public void clean()
    {
        if(bloomFilter != null) bloomFilter = null;
    }

    private BloomFilter(int L, int k) {
        this.DEFAULT_SIZE = L;
        this.seeds = new int[k];
        for (int i = 0; i < k; i++) {
            seeds[i] = (int)(Math.random()*100);
        }
        this.func = new SimpleHash[seeds.length];
        for (int i = 0; i < seeds.length; i++) {
            func[i] = new SimpleHash(DEFAULT_SIZE, seeds[i]);
        }
    }

//    public List<Integer> update(String value) {
//        List<Integer> res = new ArrayList<>();
//        for (SimpleHash f : func) {
//            int i = f.hash(value);
//            bits.set(f.hash(value), true);
//            res.add(i);
//        }
//        return res;
//    }

    /**
     * �����������Ԫ��
     * @param value
     * @return Ԫ��value �ڹ������е��±�i
     */
    public List<Integer> update(BitSet bits,String value) {
        List<Integer> res = new ArrayList<>();
        for (SimpleHash f : func) {
            int i = f.hash(value);
            bits.set(f.hash(value), true);
            res.add(i);
        }
        return res;
    }

    /**
     * �����������Ԫ��
     * @param value
     * @return Ԫ��value �ڹ������е��±�i
     */
    public List<Integer> getIndex(String value) {
        List<Integer> res = new ArrayList<>();
        for (SimpleHash f : func) {
            int i = f.hash(value);
            res.add(i);
        }
        return res;
    }

//    public void delete(String value) {
//        for (SimpleHash f : func ) {
//            Integer i = f.hash(value);
//            bits.set(f.hash(value), false);
//        }
//    }
    //���value�Ƿ������T��
    public boolean contains(BitSet bits, String value) {
        if (value == null) {
            return false;
        }
        boolean ret = true;
        for (SimpleHash f : func) {
            if(!bits.get(f.hash(value))){
                ret = false;
                break;
            }
        }
        return ret;
    }

//    public List<Integer> check(String value) {
//        List<Integer> res = new ArrayList<>();
//        if (value == null) {
//            return res;
//        }
//        for (SimpleHash f : func) {
//            int i = f.hash(value);
//            if(!bits.get(i)){
//                res.add(i);
//            }
//        }
//        return res;
//    }
    /**
     * ���Ԫ���Ƿ���T�У������򷵻�i
     * @param value
     * @return
     */
    public List<Integer> check(BitSet bits,String value) {
        List<Integer> res = new ArrayList<>();
        if (value == null) {
            return res;
        }
        for (SimpleHash f : func) {
            int i = f.hash(value);
            if(!bits.get(i)){
                res.add(i);
            }
        }
        return res;
    }

    // �ڲ��࣬simpleHash
//    public static class SimpleHash {
//        private int cap;
//        private int seed;
//
//        public SimpleHash(int cap, int seed) {
//            this.cap = cap;
//            this.seed = seed;
//        }
//
//        public int hash(String value) {
//            int result = 0;
//            int len = value.length();
//            for (int i = 0; i < len; i++) {
//                result = seed * result + value.charAt(i);
//            }
//            int res = (cap - 1) & result;
//            return res;
//        }
//    }

    //BloomFilter�����
    public static void main(String[] args){
        BloomFilter bf = BloomFilter.getInstance(1000, 10);
        List<String> strs = new ArrayList<String>();
        strs.add("123456");
        strs.add("hello word");
        strs.add("transDocId");
        strs.add("123456");
        strs.add("transDocId");
        strs.add("hello word");
        strs.add("test");
        for (int i=0;i<strs.size();i++) {
            String s = strs.get(i);
//            boolean bl = bf.contains(s);
//            if(bl){
//                System.out.println(i+","+s +" �Ѵ���");
//            }else{
//                System.out.println(bf.update(s));
            }
        }
//        bf.delete("hello word");
//        if(bf.contains("hello word")){
//            System.out.println("yes");
//        }else{
//            System.out.println("no");
//        }
//    }

}
