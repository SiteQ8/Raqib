# privesc_aws: administrator, the known IAM escalation paths, and service wildcards,
# read with permissions boundary awareness. Read-only.

analyze_privesc_aws() {
  jq -L "$RAQIB_ROOT/src/lib" -c 'include "model_aws";
    # the same list as PRIVESC_METHODS in raqib/modules/privesc_aws.py: a principal needs every
    # action of a path. tests/test_paths.py runs each one through both engines.
    def paths: [
      {t:"Can rewrite an attached policy", a:["iam:createpolicyversion"],
       f:"Remove iam:CreatePolicyVersion, or scope it to policies that grant no access this principal lacks."},
      {t:"Can roll a policy back to a more permissive version", a:["iam:setdefaultpolicyversion"],
       f:"Remove iam:SetDefaultPolicyVersion unless it is scoped to policies that cannot raise this principal\u0027s access."},
      {t:"Can attach any managed policy to a user", a:["iam:attachuserpolicy"],
       f:"Remove iam:AttachUserPolicy, or add a permissions boundary and a condition that limits which policies may be attached."},
      {t:"Can attach any managed policy to a group", a:["iam:attachgrouppolicy"],
       f:"Remove iam:AttachGroupPolicy, or restrict which policies may be attached."},
      {t:"Can attach any managed policy to a role", a:["iam:attachrolepolicy"],
       f:"Remove iam:AttachRolePolicy, or restrict which policies may be attached."},
      {t:"Can write an inline policy onto a user", a:["iam:putuserpolicy"],
       f:"Remove iam:PutUserPolicy, or add a permissions boundary that caps the effective grant."},
      {t:"Can write an inline policy onto a group", a:["iam:putgrouppolicy"],
       f:"Remove iam:PutGroupPolicy, or restrict its use."},
      {t:"Can write an inline policy onto a role", a:["iam:putrolepolicy"],
       f:"Remove iam:PutRolePolicy, or add a permissions boundary on the target roles."},
      {t:"Can mint access keys for another user", a:["iam:createaccesskey"],
       f:"Scope iam:CreateAccessKey to the principal\u0027s own user with a condition on the resource."},
      {t:"Can set a console password on a user with none", a:["iam:createloginprofile"],
       f:"Scope iam:CreateLoginProfile to the principal\u0027s own user."},
      {t:"Can reset another user\u0027s console password", a:["iam:updateloginprofile"],
       f:"Scope iam:UpdateLoginProfile to the principal\u0027s own user."},
      {t:"Can add itself to any group", a:["iam:addusertogroup"],
       f:"Remove iam:AddUserToGroup, or restrict which groups may be joined."},
      {t:"Can rewrite a role\u0027s trust policy and assume it", a:["iam:updateassumerolepolicy","sts:assumerole"],
       f:"Remove iam:UpdateAssumeRolePolicy, or scope it away from roles more privileged than this principal."},
      {t:"Can pass a role to a new EC2 instance", a:["iam:passrole","ec2:runinstances"],
       f:"Scope iam:PassRole to specific low privilege roles, and restrict ec2:RunInstances."},
      {t:"Can pass a role to a new Lambda function and run it", a:["iam:passrole","lambda:createfunction","lambda:invokefunction"],
       f:"Scope iam:PassRole to specific execution roles, and separate function creation from function invocation."},
      {t:"Can pass a role to a Lambda triggered by an event source", a:["iam:passrole","lambda:createfunction","lambda:createeventsourcemapping"],
       f:"Scope iam:PassRole to specific execution roles."},
      {t:"Can pass a role to a Glue development endpoint", a:["iam:passrole","glue:createdevendpoint"],
       f:"Scope iam:PassRole to specific Glue roles."},
      {t:"Can pass a role to a CloudFormation stack", a:["iam:passrole","cloudformation:createstack"],
       f:"Scope iam:PassRole to specific deployment roles, and restrict who may create stacks."},
      {t:"Can pass a role to a Data Pipeline", a:["iam:passrole","datapipeline:createpipeline","datapipeline:putpipelinedefinition"],
       f:"Scope iam:PassRole to specific pipeline roles."},
      {t:"Can pass a role to a SageMaker notebook", a:["iam:passrole","sagemaker:createnotebookinstance"],
       f:"Scope iam:PassRole to specific SageMaker roles."},
      {t:"Can pass a role to a CodeBuild project", a:["iam:passrole","codebuild:createproject","codebuild:startbuild"],
       f:"Scope iam:PassRole to specific CodeBuild roles."}
    ];
    def lower: {"high": "medium", "medium": "low"}[.] // .;
    # a path is subsumed when every action in it is already covered by a service
    # wildcard the principal holds, so it is reported once as the wildcard, not again.
    def subsumed($p; $actions):
      all($actions[]; . as $a | ($a | split(":")[0]) as $svc | allows($p.stmts; ($svc + ":*"); true));
    [ principals[] as $p
      | (allows($p.stmts; "*"; true)) as $wild
      | if $wild then
          ( if boundary_allows($p; "*") then
              finding("k-adm"; "critical"; "Administrator by wildcard permission"; $p;
                ($p.name + " is allowed every action on every resource, which is full control of the account.");
                "Replace the wildcard with the specific actions this principal needs."; "privilege escalation")
            else
              finding("k-adm"; "high"; "Administrator by wildcard permission"; $p;
                ($p.name + " is allowed every action, though a permissions boundary caps it. If the boundary is ever relaxed this becomes full control.");
                "Replace the wildcard with the specific actions this principal needs, and do not rely on the boundary alone."; "privilege escalation")
            end )
        elif $p.attached_admin then
          finding("k-att"; "critical"; "Administrator by attached policy"; $p;
            ($p.name + " has the AdministratorAccess policy attached, which is full control of the account.");
            "Detach AdministratorAccess and grant a role scoped to what this principal does."; "privilege escalation")
        else
          ( ["iam","sts"][] as $svc
            | if allows($p.stmts; ($svc + ":*"); true) then
                finding("k-wild"; "high"; ("Full control of " + $svc + " through a service wildcard"); $p;
                  ($p.name + " is allowed " + $svc + ":* on every resource, which is control of that whole service.");
                  ("Replace " + $svc + ":* with the specific " + $svc + " actions needed."); "privilege escalation")
              else empty end )
          ,
          ( paths[] as $m
            | if (has_all($p.stmts; $m.a) and (subsumed($p; $m.a) | not)) then
                (all($m.a[]; . as $a | allows($p.stmts; $a; true))) as $wide
                | (all($m.a[]; . as $a | boundary_allows($p; $a)) | not) as $capped
                | (if $wide then "high" else "medium" end) as $sev
                | finding("k-path"; (if $capped then ($sev | lower) else $sev end);
                    ($m.t + (if $wide then "" else ", possibly limited by a resource restriction" end)); $p;
                    ($p.name + " holds " + ($m.a|join(", ")) + ", an escalation path."
                      + (if $wide then "" else " The grant names its resources, so check that none of them has more access than this principal." end)
                      + (if $capped then " A permissions boundary does not grant these actions, so it likely caps the path. Check the boundary before relying on it." else "" end));
                    $m.f; "privilege escalation")
              else empty end )
        end
    ]' "$1"
}
