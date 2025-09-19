package basic.utils;

import basic.access.parser.BinaryTreeNode;
import basic.access.parser.PolicyParser;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

/**
 * this msp support and or gate in policy,the method is similar to the way that FAME implement MSP in python environment using charm-crypto tools
 */
public class MSP_ANDOR {
    private static char SPACE = ' ';
    int len_longest_row = 1;
    Pairing pairing;

    /**
     * generate the msp matrix from the string policy
     *
     * @param pairing
     * @param accessPolicyString
     * @return return a msp matrix
     * @throws Exception
     */
    public Map<String, Element[]> convert_policy_to_msp(Pairing pairing, String accessPolicyString) throws Exception {
        this.pairing = pairing;
        String formattedPolicy = StringPolicyFormat(accessPolicyString);
        BinaryTreeNode rootBinaryTreeNode = new PolicyParser().parse(formattedPolicy);
        BinaryTreeNode.updateParentPointer(rootBinaryTreeNode);
        Element[] current_vector = new Element[]{pairing.getZr().newOneElement().getImmutable()};
        Map<String, Element[]> res = genMSPMatrix(rootBinaryTreeNode, current_vector);
        return res;
    }

    /**
     * based on the boolean tree to generate the msp matrix
     *
     * @param tree
     * @param current_vector
     * @return
     */
    public Map<String, Element[]> genMSPMatrix(BinaryTreeNode tree, Element[] current_vector) {
        if (tree == null) {
            return null;
        }
        BinaryTreeNode.NodeType nodeType = tree.getType();
        if (nodeType.equals(BinaryTreeNode.NodeType.LEAF)) {
            Map<String, Element[]> res = new HashMap<>();
            res.put(tree.getValue(), current_vector);
            return res;
        }
        if (nodeType.equals(BinaryTreeNode.NodeType.OR)) {
            Map<String, Element[]> left_res = genMSPMatrix(tree.getLeft(), current_vector);
            Map<String, Element[]> right_res = genMSPMatrix(tree.getRight(), current_vector);
            left_res.putAll(right_res);
            return left_res;
        }
        if (nodeType.equals(BinaryTreeNode.NodeType.AND)) {
            int length = current_vector.length;
            Element[] left_vector = new Element[length + (len_longest_row - length) + 1];
            System.arraycopy(current_vector, 0, left_vector, 0, current_vector.length);
            for (int i = 0; i < (len_longest_row - length); i++) {
                left_vector[length + i] = pairing.getZr().newZeroElement().getImmutable();
            }
            left_vector[left_vector.length - 1] = pairing.getZr().newOneElement().getImmutable();

            Element[] right_vector = new Element[len_longest_row + 1];
            for (int i = 0; i < len_longest_row; i++) {
                right_vector[i] = pairing.getZr().newZeroElement().getImmutable();
            }
            right_vector[right_vector.length - 1] = pairing.getZr().newOneElement().negate().getImmutable();
            len_longest_row += 1;
            Map<String, Element[]> left_res = genMSPMatrix(tree.getLeft(), left_vector);
            Map<String, Element[]> right_res = genMSPMatrix(tree.getRight(), right_vector);
            left_res.putAll(right_res);
            return left_res;
        }
        return null;
    }

    /**
     * check whether a attr set satisfies a policy
     *
     * @param policy
     * @param attrs
     * @return return the minimum attr set satisfying the policy
     */
    public String[] checkAttrIsSatisfyPolicy(String policy, String[] attrs) {
        String formattedPolicy = StringPolicyFormat(policy);
        BinaryTreeNode rootBinaryTreeNode = new PolicyParser().parse(formattedPolicy);
        BinaryTreeNode.updateParentPointer(rootBinaryTreeNode);
        Set<String> attr = new HashSet<>();
        Collections.addAll(attr, attrs);
        Map<Boolean, String[]> res = check(rootBinaryTreeNode, attr);
        if (res.containsKey(true)) {
            String[] miniAttr = res.get(true);
            return miniAttr;
        } else {
            return new String[]{};
        }
        //remove  Redundancy Attribute

    }

//    /**
//     * check whether the attrs satisfy the policy is satisfy the policy
//     * @param tree
//     * @param attrs
//     * @return
//     */
//    public Boolean check(BinaryTreeNode tree, Set<String> attrs){
//        if(tree==null){
//            return null;
//        }
//        BinaryTreeNode.NodeType nodeType = tree.getType();
//        if (nodeType.equals(BinaryTreeNode.NodeType.LEAF)) {
//            if(attrs.contains(tree.getValue())){
//                return true;
//            }else {
//                return false;
//            }
//        }
//        if (nodeType.equals(BinaryTreeNode.NodeType.OR)) {
//            Boolean left_res = check(tree.getLeft(), attrs);
//            Boolean right_res = check(tree.getRight(), attrs);
//            return left_res||right_res;
//        }
//        if (nodeType.equals(BinaryTreeNode.NodeType.AND)) {
//            Boolean left_res = check(tree.getLeft(), attrs);
//            Boolean right_res = check(tree.getRight(), attrs);
//            return left_res &&right_res;
//        }
//        return null;
//    }

    /**
     * check whether the attrs satisfy the policy,if satisfy, and find the Minimum attribute set that satisfy the policy
     *
     * @param tree
     * @param attrs
     * @return
     */
    public Map<Boolean, String[]> check(BinaryTreeNode tree, Set<String> attrs) {
        if (tree == null) {
            return null;
        }
        BinaryTreeNode.NodeType nodeType = tree.getType();
        Map<Boolean, String[]> left_res = check(tree.getLeft(), attrs);
        Map<Boolean, String[]> right_res = check(tree.getRight(), attrs);

        if (nodeType.equals(BinaryTreeNode.NodeType.LEAF)) {
            if (attrs.contains(tree.getValue())) {
                Map<Boolean, String[]> res = new HashMap<>();
                res.put(true, new String[]{tree.getValue()});
                return res;
            } else {
                Map<Boolean, String[]> res = new HashMap<>();
                res.put(false, new String[]{tree.getValue()});
                return res;
            }
        }
        if (nodeType.equals(BinaryTreeNode.NodeType.OR)) {
            Map<Boolean, String[]> res = new HashMap<>();
            if (left_res.keySet().contains(true)) {
                res.put(true, left_res.get(true));
                return res;
            } else if (right_res.keySet().contains(true)) {
                res.put(true, right_res.get(true));
                return res;
            } else {
                res.put(false, new String[]{});
                return res;
            }
        }
        if (nodeType.equals(BinaryTreeNode.NodeType.AND)) {
            Map<Boolean, String[]> res = new HashMap<>();
            if (left_res.keySet().contains(true) && right_res.keySet().contains(true)) {
                String[] left = left_res.get(true);
                String[] right = right_res.get(true);
                String[] all = new String[left.length + right.length];
                System.arraycopy(left, 0, all, 0, left.length);
                System.arraycopy(right, 0, all, left.length, right.length);
                res.put(true, all);
                return res;
            } else if (left_res.keySet().contains(true) && !right_res.keySet().contains(true)) {
                res.put(false, left_res.get(true));
                return res;
            } else if (!left_res.keySet().contains(true) && right_res.keySet().contains(true)) {
                res.put(false, right_res.get(true));
                return res;
            } else {
                res.put(false, new String[]{});
                return res;
            }
        }
        return null;
    }

    private static String StringPolicyFormat(String policy) {
        policy = policy.trim();
        policy = policy.replaceAll("\\(", "(" + SPACE);
        policy = policy.replaceAll("\\)", SPACE + ")");
        return policy;
    }

    public static void main(String[] args) {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element f = pairing.getZr().newZeroElement().getImmutable();
        Element f1 = pairing.getZr().newOneElement().getImmutable();
        Element t = g.powZn(f).getImmutable();
        Element t1 = g.powZn(f1).getImmutable();

        MSP_ANDOR msp = new MSP_ANDOR();
        String accessPolicy = "((ONE and THREE) or (TWO and FOUR))";
        String[] attrs = new String[]{"ONE", "THREE", "TWO"};
        String[] attrs1 = new String[]{"TWO", "FOUR"};
        String[] attrs2 = new String[]{"ONE", "TWO"};
        try {
            Map<String, Element[]> res = msp.convert_policy_to_msp(pairing, accessPolicy);
//            String[] res1 = msp.checkAttrIsSatisfyPolicy(accessPolicy,attrs);
//            String[] res2 = msp.checkAttrIsSatisfyPolicy(accessPolicy,attrs1);
            String[] res3 = msp.checkAttrIsSatisfyPolicy(accessPolicy, attrs2);
            if (res3.length == 0) {
                System.out.println("no");
            } else {
                System.out.println("yes");
            }
            String[] attrs11 = new String[]{"ONE", "THREE"};
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
