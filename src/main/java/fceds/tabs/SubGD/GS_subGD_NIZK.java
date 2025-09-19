package fceds.tabs.SubGD;

import basic.PairParameterUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.util.ArrayList;
import java.util.List;

public class GS_subGD_NIZK {
    Pairing pairing;
    CRS_subGD crs;

    public GS_subGD_NIZK(Pairing pairing) {
        this.pairing = pairing;
        this.crs = new CRS_subGD(pairing);

    }

    public CRS_subGD getCrs() {
        return crs;
    }

    public Statement_subGD generateStatement(CRS_subGD crs, Witness witness, int num) {
        int aLength = witness.getY() != null ? witness.getY().getLength() : 0;
        int bLength = witness.getX() != null ? witness.getX().getLength() : 0;
        List<Statement> statements_PPE = new ArrayList<>();
        for (int i = 0; i < num; i++) {
            statements_PPE.add( createStatement_PPE(crs,aLength,witness.getY()) );
        }
        List<Statement> statements_QE = new ArrayList<>();
        for (int i = 0; i < num; i++) {
            statements_QE.add(createStatement_QE(crs, bLength, witness.getX()));
        }
        Statement_subGD statement_subGD = new Statement_subGD(statements_PPE, null, statements_QE);
        return statement_subGD;
    }

    public Statement createStatement_PPE(CRS_subGD crs, Integer aLength, Vector y) {
        Pairing pairing = crs.getPairing();
        Element[] aElements = new Element[aLength];
        for (int i = 0; i < aLength; i++) {
            aElements[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        Matrix gamma = Matrix.random(pairing.getZr(), aLength, aLength);
        Vector a = new Vector(aElements);
        Element t = a.pair(y, pairing);
        if (gamma != null) {
            Vector tmp = gamma.multiply(y);
            t = t.add(y.pair(tmp, pairing)).getImmutable();
        }
        Statement statement = new Statement(a, null, gamma, t);
        return statement;
    }

    public Statement createStatement_QE(CRS_subGD crs, Integer bLength, Vector x) {
        Pairing pairing = crs.getPairing();
        Element[] bElements = new Element[bLength];
        for (int i = 0; i < bLength; i++) {
            bElements[i] = pairing.getZr().newRandomElement().getImmutable();
        }
        Matrix gamma = Matrix.random(pairing.getZr(), bLength, bLength);
        Vector b = new Vector(bElements);
        Element t = x.mul_subGD(b, pairing);
        if (gamma != null) {
            Vector tmp = gamma.multiply(x);
            t = t.add(x.mul_subGD(tmp, pairing)).getImmutable();
        }
        Statement statement = new Statement(null, b, gamma, t);
        return statement;
    }
//    public Statement createStatement_QE(CRS_subGD crs,Vector b, Vector x,Matrix gamma) {
//        Pairing pairing = crs.getPairing();
//        Element t = x.mul_subGD(b, pairing);
//        if (gamma != null) {
//            Vector tmp = gamma.multiply(x);
//            t = t.add(x.mul_subGD(tmp, pairing)).getImmutable();
//        }
//        Statement statement = new Statement(null, b, gamma, t);
//        return statement;
//    }

    public Proof_subGD generateProof(CRS_subGD crs, Statement_subGD statement_subGD, Witness witness) {
        Vector U = crs.getU();
        Vector P = crs.getP();
        Matrix R = Matrix.random(pairing.getZr(), witness.getX().getLength(), 1);
        Matrix S = Matrix.random(pairing.getZr(), witness.getY().getLength(), 1);
        Vector c = R != null ?  witness.getX().mulZn_subGD(P.get(0),crs.getPairing()).add(R.getColumn(0).mulZn_subGD(U.get(0),pairing)) : null;//the whole of C
        Vector d = S != null ? witness.getY().add(S.multiply(U)) : null;//the whole of D
        List<SingleProof_subGD> proofs_PPE = new ArrayList<>();
        for(int i=0;i<statement_subGD.getStatements_PPE().size();i++){
            proofs_PPE.add( generateProof_PPE(crs,statement_subGD.getStatements_PPE().get(i),witness,S,d) );//part of D
        }

        List<SingleProof_subGD> proofs_QE = new ArrayList<>();
        for (int i = 0; i < statement_subGD.getStatements_QE().size(); i++) {
            proofs_QE.add(generateProof_QE(crs, statement_subGD.getStatements_QE().get(i), witness, R, c));//part of C
        }
        Proof_subGD proof_subGD = new Proof_subGD(c, d, proofs_PPE, null, proofs_QE);
        return proof_subGD;
    }

    /**
     * generate one proof for pairing product equation
     *
     * @param crs
     * @param witness
     * @return
     */
    public SingleProof_subGD generateProof_PPE(CRS_subGD crs, Statement statement, Witness witness, Matrix S, Vector d) {
        Vector U = crs.getU();
//        Vector d = S != null ? witness.getY().add( S.multiply(U) ) : null;
        Vector thta = S.getTranspose().multiply(statement.getA());
        if (statement.getGamma() != null) {
            thta = thta.add(S.getTranspose().multiply(statement.getGamma().add(statement.getGamma().getTranspose())).multiply(witness.getY()))
                    .add(S.getTranspose().multiply(statement.getGamma()).multiply(S).multiply(U));
        }
        SingleProof_subGD singleProof = new SingleProof_subGD(thta, null, d);
        return singleProof;
    }

    /**
     * generate one proof for quadratic equation
     *
     * @param crs
     * @param witness
     * @return
     */
    public SingleProof_subGD generateProof_QE(CRS_subGD crs, Statement statement, Witness witness, Matrix R, Vector c) {
        Vector U = crs.getU();
        Vector P = crs.getP();

        Element rb = R.getColumn(0).mul_subGD(statement.getB(),pairing);
        Element theta = P.get(0).mulZn(rb).getImmutable();

        if (statement.getGamma() != null) {
            Vector r_gamma_gammaT = R.getTranspose().multiply(statement.getGamma().add(statement.getGamma().getTranspose())).multiply(witness.getX());
            Matrix r_gamma_r = R.getTranspose().multiply(statement.getGamma()).multiply(R);
            theta = theta.add(P.get(0).mulZn(r_gamma_gammaT.get(0)))
                    .add(U.get(0).mulZn(r_gamma_r.get(0, 0)));
        }
        SingleProof_subGD singleProof = new SingleProof_subGD(new Vector(new Element[]{theta}), c, null);
        return singleProof;
    }

    public Boolean verify(CRS_subGD crs, Statement_subGD statement_subGD, Proof_subGD proof_subGD) {
        Boolean res = true;
        for (int i = 0; i < statement_subGD.getStatements_PPE().size(); i++) {
            res = verify_PPE(crs, statement_subGD.getStatements_PPE().get(i), proof_subGD.getProofs_PPE().get(i));
            if (res) {
                System.out.println("========  " + i + "  verify FFE success ========");
            } else {
                System.out.println("========  " + i + "  verify FFE fail ========");
                break;
            }
        }

        for (int i = 0; i < statement_subGD.getStatements_QE().size(); i++) {
            res = verify_QE(crs, statement_subGD.getStatements_QE().get(i), proof_subGD.getProofs_QE().get(i));
            if (res) {
                System.out.println("========  " + i + "  verify QE success ========");
            } else {
                System.out.println("========  " + i + "  verify QE fail ========");
                break;
            }
        }
        return res;
    }

    /**
     * verify one pairing product equation
     *
     * @param crs
     * @param statement
     * @param proof
     */
    public Boolean verify_PPE(CRS_subGD crs, Statement statement, SingleProof_subGD proof) {
        Pairing pairing = crs.getPairing();
        Element lhs = statement.getA().pair(proof.getD(), pairing);
        if (statement.getGamma() != null) {
            lhs = lhs.add(proof.getD().pair(statement.getGamma().multiply(proof.getD()), pairing));
        }

        Element rhs = statement.getT().add(pairing.pairing(crs.getU().get(0), proof.getTheta().get(0)));
        Boolean result = lhs.isEqual(rhs);
        return result;
    }

    /**
     * verify one quadratic equation
     *
     * @param crs
     * @param statement
     * @param proof
     */
    public Boolean verify_QE(CRS_subGD crs, Statement statement, SingleProof_subGD proof) {
        Pairing pairing = crs.getPairing();
        Vector biP = statement.getB().mulZn_subGD(crs.getP().get(0), pairing);
        Element lhs = proof.getC().pair(biP, pairing);
        if (statement.getGamma() != null) {
            lhs = lhs.add(proof.getC().pair(statement.getGamma().multiply(proof.getC()), pairing));
        }
        Element epp = pairing.pairing(crs.P, crs.P.mulZn(statement.getT())).getImmutable();
        Element u_theta = pairing.pairing(crs.U, proof.getTheta().get(0)).getImmutable();

        Element rhs = epp.add( u_theta ).getImmutable();
        Boolean result = lhs.isEqual(rhs);
        return result;
    }

    public static void main(String[] args) {

        Pairing pairing = PairParameterUtils.getPairingFromString("a1_2_512");
        Element r1 = pairing.getZr().newOneElement().getImmutable();
        Element r2 = pairing.getZr().newOneElement().getImmutable();
        Element r22 = pairing.getZr().newZeroElement().getImmutable();
        Element r3 = r1.add(r2);
        int xNum = 5;
        int yNum = 3;
        Element[] x = new Element[xNum];
        Element[] y = new Element[yNum];
        for (int i = 0; i < xNum; i++) {
            x[i] = pairing.getZr().newRandomElement().getImmutable();
        }
        for (int i = 0; i < yNum; i++) {
            y[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        Witness witness = new Witness(new Vector(x), new Vector(y));
        GS_subGD_NIZK  nizk = new GS_subGD_NIZK(pairing);
        CRS_subGD crs = nizk.crs;
        Statement_subGD statement = nizk.generateStatement(crs, witness, 1);
        Proof_subGD proof = nizk.generateProof(crs, statement, witness);
        Boolean res = nizk.verify(crs, statement, proof);

//        Element p = pairing.getG1().newRandomElement().getImmutable();
//        Element r = pairing.getZr().newRandomElement().getImmutable();
//        Element U = p.mulZn(r).getImmutable();
//        Element ri = pairing.getZr().newRandomElement().getImmutable();
//        Element xi = pairing.getZr().newRandomElement().getImmutable();
//        Element B = pairing.getZr().newRandomElement().getImmutable();
//        Element tmp = pairing.pairing(p.mulZn(xi).add(U.mulZn(ri)),p.mulZn(B)).getImmutable();
//        Element tmp1 = pairing.pairing(p.mulZn(xi),p.mulZn(B)).add( pairing.pairing(U.mulZn(ri),p.mulZn(B)) ).getImmutable();
//        if(tmp.isEqual(tmp1)){
//            System.out.println("OK");
//        }else {
//            System.out.println("NO");
//        }
//        Element ZR = pairing.getZr().newRandomElement().getImmutable();
//        Element ZR1 = pairing.getZr().newRandomElement().getImmutable();
//        Element SUM = ZR.add(ZR1);
//        Element SUM1 = ZR.mul(ZR1);
//        Element SUM2 = ZR.mulZn(ZR1);

//        TypeA1CurveGenerator pg = new TypeA1CurveGenerator(2, 128);
//        PairingParameters typeA1Params = pg.generate();
//        Pairing pairing = PairingFactory.getPairing(typeA1Params);

    }
}
